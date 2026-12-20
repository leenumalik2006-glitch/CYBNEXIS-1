package com.cybnexis.service;

import com.cybnexis.admin.AuditLogger;
import com.cybnexis.dsa.CyberStack;
import com.cybnexis.model.BlocklistEntry;
import com.cybnexis.model.User;
import com.cybnexis.repository.BlocklistRepository;
import com.cybnexis.repository.UserRepository;

import java.sql.SQLException;
import java.util.List;
import java.net.InetAddress;
import java.net.Inet6Address;
import java.net.UnknownHostException;

/**
 * Manages the simulated IP blocklist.
 * Uses CyberStack to support undo of the last action.
 * No real firewall or OS-level blocking is performed.
 */
public class BlocklistService {

    private final BlocklistRepository repo;
    private final AuditLogger auditLogger;
    private final UserRepository userRepository;

    // DSA: Stack stores last actions for undo (LIFO)
    private static class BlockAction {
        String ip;
        String type; // "ADD" or "REMOVE"
        BlockAction(String ip, String type) { this.ip = ip; this.type = type; }
    }
    private final CyberStack<BlockAction> actionHistory = new CyberStack<>();

    public BlocklistService(BlocklistRepository repo, AuditLogger auditLogger, UserRepository userRepository) {
        this.repo        = repo;
        this.auditLogger = auditLogger;
        this.userRepository = userRepository;
    }

    public synchronized void blockIP(String ip, String reason, User performer) throws SQLException {
        performer = requireAdministrator(performer);
        validateIpAddress(ip);
        if (reason == null) reason = "";
        reason = reason.trim();
        if (reason.length() > 1000) throw new IllegalArgumentException("Blocklist reason must be at most 1000 characters.");
        if (repo.isBlocked(ip)) throw new IllegalStateException(ip + " is already blocked.");

        BlocklistEntry entry = new BlocklistEntry();
        entry.setIpAddress(ip);
        entry.setReason(reason);
        entry.setAddedBy(performer.getId());
        repo.save(entry);
        repo.logHistory(ip, "ADD", performer.getId(), reason);
        actionHistory.push(new BlockAction(ip, "ADD"));

        auditLogger.log(performer, "BLOCK_IP", "IP", ip, "Blocked: " + reason);
    }

    public synchronized void unblockIP(String ip, User performer) throws SQLException {
        performer = requireAdministrator(performer);
        validateIpAddress(ip);
        if (!repo.isBlocked(ip)) throw new IllegalStateException(ip + " is not currently blocked.");

        repo.deactivate(ip);
        repo.logHistory(ip, "REMOVE", performer.getId(), "Manual removal");
        actionHistory.push(new BlockAction(ip, "REMOVE"));

        auditLogger.log(performer, "UNBLOCK_IP", "IP", ip, "Unblocked by admin");
    }

    /**
     * Undo the last block or unblock action.
     * Uses CyberStack.pop() — O(1).
     */
    public synchronized String undoLastAction(User performer) throws SQLException {
        performer = requireAdministrator(performer);
        if (actionHistory.isEmpty()) return "No actions to undo.";
        BlockAction last = actionHistory.peek();
        String msg;
        if ("ADD".equals(last.type)) {
            // Undo a block = unblock
            repo.deactivate(last.ip);
            repo.logHistory(last.ip, "REMOVE", performer.getId(), "Undo of block");
            msg = "Undid block of " + last.ip;
        } else {
            // Undo a remove = re-block
            BlocklistEntry e = new BlocklistEntry();
            e.setIpAddress(last.ip);
            e.setReason("Restored by undo");
            e.setAddedBy(performer.getId());
            repo.save(e);
            repo.logHistory(last.ip, "ADD", performer.getId(), "Undo of unblock");
            msg = "Undid unblock of " + last.ip + " — re-blocked.";
        }
        actionHistory.pop();
        auditLogger.log(performer, "UNDO_ACTION", "IP", last.ip, msg);
        return msg;
    }

    public boolean isBlocked(String ip) throws SQLException { return repo.isBlocked(ip); }
    public List<BlocklistEntry> getActiveList() throws SQLException { return repo.findActive(); }
    public List<BlocklistEntry> getFullHistory() throws SQLException { return repo.findAll(); }
    public synchronized int undoStackSize() { return actionHistory.size(); }

    private User requireAdministrator(User performer) throws SQLException {
        if (performer == null) throw new SecurityException("Administrator authorization is required.");
        User current = userRepository.findById(performer.getId());
        RoleAuthorization.requireAdministrator(current);
        return current;
    }

    private void validateIpAddress(String ip) {
        if (ip == null || ip.isBlank()) throw new IllegalArgumentException("An IP address is required.");
        String value = ip.trim();
        try {
            if (value.indexOf(':') >= 0) {
                InetAddress address = InetAddress.getByName(value);
                if (!(address instanceof Inet6Address)) {
                    throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.");
                }
            } else if (value.indexOf('.') >= 0) {
                String[] parts = value.split("\\.", -1);
                if (parts.length != 4) throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.");
                for (String part : parts) {
                    int octet = Integer.parseInt(part);
                    if (octet < 0 || octet > 255) throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.");
                }
            } else {
                throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.");
            }
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.", ex);
        } catch (UnknownHostException ex) {
            throw new IllegalArgumentException("A valid IPv4 or IPv6 address is required.", ex);
        }
    }
}
