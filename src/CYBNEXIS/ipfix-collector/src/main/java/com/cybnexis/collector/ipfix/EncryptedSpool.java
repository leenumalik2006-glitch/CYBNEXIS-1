package com.cybnexis.collector.ipfix;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class EncryptedSpool {
    private static final String DIRECTORY_LOCK = ".cybnexis-spool.lock";
    private static final String REPLAY_LOCK = ".cybnexis-spool-replay.lock";
    private static final String POLICY_FILE = ".cybnexis-spool.policy";
    private final Path directory;
    private final SecretKey key;
    private final long maxBytes;
    private final SpoolEncryptor encryptor;
    private final TemporaryWriter temporaryWriter;
    private final RecordMover recordMover;

    public EncryptedSpool(String directory, String keyHex, long maxBytes) throws Exception {
        this(directory, keyHex, maxBytes, EncryptedSpool::encryptRecord,
                EncryptedSpool::writeTemporary, EncryptedSpool::moveIntoPlace);
    }

    EncryptedSpool(String directory, String keyHex, long maxBytes,
                   SpoolEncryptor encryptor, TemporaryWriter temporaryWriter,
                   RecordMover recordMover) throws Exception {
        Path configuredDirectory = Path.of(directory).toAbsolutePath().normalize();
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("Spool capacity must be positive.");
        }
        this.maxBytes = maxBytes;
        this.encryptor = encryptor;
        this.temporaryWriter = temporaryWriter;
        this.recordMover = recordMover;
        Files.createDirectories(configuredDirectory);
        this.directory = configuredDirectory.toRealPath();
        if (keyHex == null || keyHex.isBlank()) {
            throw new IllegalArgumentException(
                    "CYBNEXIS_IPFIX_SPOOL_KEY_HEX is required when the spool is enabled.");
        }
        byte[] keyBytes = HexFormat.of().parseHex(keyHex);
        if (keyBytes.length != 32) {
            throw new IllegalArgumentException("Spool key must be 32 bytes (64 hex characters).");
        }
        this.key = new SecretKeySpec(keyBytes, "AES");
        verifySharedConfiguration(keyBytes);
    }

    private void verifySharedConfiguration(byte[] keyBytes) throws Exception {
        String keyFingerprint = HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(keyBytes));
        byte[] expected = (maxBytes + "\n" + keyFingerprint)
                .getBytes(StandardCharsets.US_ASCII);
        SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
            Path policy = directory.resolve(POLICY_FILE);
            if (Files.exists(policy)) {
                byte[] existing = Files.readAllBytes(policy);
                if (!MessageDigest.isEqual(expected, existing)) {
                    throw new IllegalStateException(
                            "Spool directory is already configured with a different key or capacity.");
                }
                return null;
            }
            Path temporaryPolicy = directory.resolve(
                    POLICY_FILE + "." + UUID.randomUUID() + ".metadata");
            try {
                Files.write(temporaryPolicy, expected,
                        StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
                try {
                    Files.move(temporaryPolicy, policy,
                            StandardCopyOption.ATOMIC_MOVE);
                } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
                    Files.move(temporaryPolicy, policy);
                }
            } finally {
                Files.deleteIfExists(temporaryPolicy);
            }
            return null;
        });
    }

    public void enqueue(String batchId, String json)
            throws AdmissionException {
        Path target;
        try {
            target = pathFor(batchId);
        } catch (Exception ex) {
            throw new AdmissionException(AdmissionFailure.PERSISTENCE, ex);
        }
        byte[] record;
        try {
            record = encryptor.encrypt(key, json);
        } catch (GeneralSecurityException | RuntimeException ex) {
            throw new AdmissionException(AdmissionFailure.ENCRYPTION, ex);
        }
        try {
            SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
                long prospectiveSize = prospectiveStorageBytes(record.length);
                if (prospectiveSize > maxBytes) {
                    throw new CapacityExceededException();
                }
                Path temporary =
                        directory.resolve(target.getFileName().toString() + ".tmp");
                try {
                    if (Files.exists(temporary)) quarantine(temporary);
                    temporaryWriter.write(temporary, record);
                } catch (Exception ex) {
                    quarantineIfPresent(temporary, ex);
                    throw new AdmissionException(
                            AdmissionFailure.TEMPORARY_WRITE, ex);
                }
                try {
                    recordMover.move(temporary, target);
                } catch (IOException | RuntimeException ex) {
                    quarantineIfPresent(temporary, ex);
                    throw new AdmissionException(AdmissionFailure.DISK_IO, ex);
                }
                return null;
            });
        } catch (CapacityExceededException ex) {
            throw ex;
        } catch (AdmissionException ex) {
            throw ex;
        } catch (SpoolDirectoryLock.LockUnavailableException ex) {
            throw new AdmissionException(AdmissionFailure.LOCK, ex);
        } catch (Exception ex) {
            throw new AdmissionException(AdmissionFailure.DISK_IO, ex);
        }
    }

    private static byte[] encryptRecord(SecretKey key, String json)
            throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        byte[] ciphertext = cipher.doFinal(json.getBytes(StandardCharsets.UTF_8));
        byte[] record = new byte[nonce.length + ciphertext.length];
        System.arraycopy(nonce, 0, record, 0, nonce.length);
        System.arraycopy(ciphertext, 0, record, nonce.length, ciphertext.length);
        return record;
    }

    private static void writeTemporary(Path temporary, byte[] record)
            throws IOException {
        try (FileChannel channel = FileChannel.open(temporary,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING)) {
            channel.write(java.nio.ByteBuffer.wrap(record));
            channel.force(true);
        }
    }

    private static void moveIntoPlace(Path temporary, Path target)
            throws IOException {
        try {
            Files.move(temporary, target,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
            Files.move(temporary, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    public void acknowledge(String batchId) throws Exception {
        Path target = pathFor(batchId);
        SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
            Files.deleteIfExists(target);
            return null;
        });
    }

    public ReplayResult replay(CentralIngestionClient client) throws Exception {
        return SpoolDirectoryLock.withLock(directory, REPLAY_LOCK,
                () -> replayUnderReplayLock(client));
    }

    private ReplayResult replayUnderReplayLock(CentralIngestionClient client)
            throws Exception {
        int replayAttempted = 0;
        int replayed = 0;
        int failed = 0;
        int retryableFailures = 0;
        int permanentFailures = 0;
        SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
            for (Path path : filesWithSuffix(".tmp")) quarantine(path);
            return null;
        });
        List<Path> files = SpoolDirectoryLock.withLock(
                directory, DIRECTORY_LOCK, () -> filesWithSuffix(".enc"));
        for (Path path : files) {
            byte[] record = SpoolDirectoryLock.withLock(
                    directory, DIRECTORY_LOCK, () ->
                            Files.exists(path) ? Files.readAllBytes(path) : null);
            if (record == null) continue;
            try {
                    if (record.length < 28) {
                        quarantineIfUnchanged(path, record);
                        continue;
                    }
                    byte[] nonce = new byte[12];
                    System.arraycopy(record, 0, nonce, 0, 12);
                    byte[] ciphertext = new byte[record.length - 12];
                    System.arraycopy(record, 12, ciphertext, 0, ciphertext.length);
                    Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                    cipher.init(Cipher.DECRYPT_MODE, key,
                            new GCMParameterSpec(128, nonce));
                    String envelope = new String(cipher.doFinal(ciphertext),
                            StandardCharsets.UTF_8);
                    String batchId = envelopeField(
                            envelope,
                            Pattern.compile("\"batchId\"\\s*:\\s*\"([^\"]+)\""));
                    String checksum = envelopeField(
                            envelope,
                            Pattern.compile("\"checksum\"\\s*:\\s*\"([0-9a-fA-F]{64})\""));
                    if (batchId == null || checksum == null) {
                        replayAttempted++;
                        CentralIngestionClient.DeliveryResult result =
                                client.deliverWithResult(
                                        "{\"events\":[" + envelope + "]}",
                                        null, null);
                        if (result.status()
                                == CentralIngestionClient.DeliveryStatus.SUCCESS) {
                            deleteIfUnchanged(path, record);
                            replayed++;
                        } else {
                            failed++;
                            if (result.status()
                                    == CentralIngestionClient.DeliveryStatus.RETRYABLE_FAILURE) {
                                retryableFailures++;
                            } else {
                                permanentFailures++;
                            }
                        }
                        continue;
                    }
                    CollectorBatchChecksum.ReplayEnvelope replay =
                            CollectorBatchChecksum.normalizeReplayEnvelope(
                                    envelope, checksum);
                    replayAttempted++;
                    CentralIngestionClient.DeliveryResult result =
                            client.deliverWithResult(
                                    replay.json(), batchId, replay.checksum());
                    if (result.status()
                            == CentralIngestionClient.DeliveryStatus.SUCCESS) {
                        deleteIfUnchanged(path, record);
                        replayed++;
                    } else {
                        failed++;
                        if (result.status()
                                == CentralIngestionClient.DeliveryStatus.RETRYABLE_FAILURE) {
                            retryableFailures++;
                        } else {
                            permanentFailures++;
                        }
                    }
                } catch (javax.crypto.AEADBadTagException
                        | java.nio.BufferUnderflowException ex) {
                    quarantineIfUnchanged(path, record);
                }
        }
        return new ReplayResult(
                replayAttempted, replayed, failed,
                retryableFailures, permanentFailures,
                backlogRecordCount());
    }

    public long backlogBytes() throws Exception {
        return SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK,
                () -> totalBytesForSuffixes(".enc"));
    }

    public int backlogRecordCount() throws Exception {
        return SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK,
                () -> filesWithSuffix(".enc").size());
    }

    public int corruptRecordCount() throws Exception {
        return SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK,
                () -> filesWithSuffix(".corrupt").size());
    }

    private void quarantine(Path path) throws Exception {
        String name = path.getFileName().toString();
        if (name.endsWith(".tmp")) name = name.substring(0, name.length() - 4);
        if (name.endsWith(".enc")) name = name.substring(0, name.length() - 4);
        Path target = directory.resolve(name + ".corrupt");
        if (Files.exists(target)) {
            target = directory.resolve(name + "." + UUID.randomUUID() + ".corrupt");
        }
        try {
            Files.move(path, target, StandardCopyOption.ATOMIC_MOVE);
        } catch (java.nio.file.AtomicMoveNotSupportedException ex) {
            Files.move(path, target);
        }
    }

    private void quarantineIfPresent(Path path, Exception original) {
        try {
            if (Files.exists(path)) quarantine(path);
        } catch (Exception ex) {
            original.addSuppressed(ex);
        }
    }

    private void quarantineIfUnchanged(Path path, byte[] expected) throws Exception {
        SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
            if (Files.exists(path)
                    && Arrays.equals(Files.readAllBytes(path), expected)) {
                quarantine(path);
            }
            return null;
        });
    }

    private void deleteIfUnchanged(Path path, byte[] expected) throws Exception {
        SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK, () -> {
            if (Files.exists(path)
                    && Arrays.equals(Files.readAllBytes(path), expected)) {
                Files.delete(path);
            }
            return null;
        });
    }

    private String envelopeField(String envelope, Pattern pattern) {
        Matcher matcher = pattern.matcher(envelope);
        return matcher.find() ? matcher.group(1) : null;
    }

    public long sizeBytes() throws Exception {
        return SpoolDirectoryLock.withLock(directory, DIRECTORY_LOCK,
                this::sizeBytesUnderLock);
    }

    private long prospectiveStorageBytes(int recordLength) throws Exception {
        return Math.addExact(sizeBytesUnderLock(), recordLength);
    }

    private long sizeBytesUnderLock() throws IOException {
        return totalBytesForSuffixes(".enc", ".tmp", ".corrupt");
    }

    private long totalBytesForSuffixes(String... suffixes) throws IOException {
        long total = 0;
        for (Path path : filesWithSuffix(suffixes)) {
            total = Math.addExact(total, Files.size(path));
        }
        return total;
    }

    private List<Path> filesWithSuffix(String... suffixes) throws IOException {
        List<Path> files = new ArrayList<>();
        try (var stream = Files.list(directory)) {
            stream.filter(path -> {
                        String name = path.getFileName().toString();
                        for (String suffix : suffixes) {
                            if (name.endsWith(suffix)) return true;
                        }
                        return false;
                    })
                    .sorted()
                    .forEach(files::add);
        } catch (UncheckedIOException ex) {
            throw ex.getCause();
        }
        return files;
    }

    private Path pathFor(String batchId) throws NoSuchAlgorithmException {
        if (batchId == null || batchId.isBlank()) {
                    throw new IllegalArgumentException("A spool batch identity is required.");
        }
        byte[] digest = MessageDigest.getInstance("SHA-256")
                        .digest(batchId.getBytes(StandardCharsets.UTF_8));
        return directory.resolve(HexFormat.of().formatHex(digest) + ".enc");
    }

    public enum AdmissionFailure {
        CAPACITY,
        LOCK,
        ENCRYPTION,
        TEMPORARY_WRITE,
        DISK_IO,
        PERSISTENCE
    }

    public static final class CapacityExceededException
            extends IllegalStateException {
        private CapacityExceededException() {
            super("Encrypted spool capacity exceeded.");
        }
    }

    public static final class AdmissionException extends IOException {
        private final AdmissionFailure failure;

        private AdmissionException(AdmissionFailure failure, Throwable cause) {
            super("Encrypted spool admission failed: " + failure, cause);
            this.failure = failure;
        }

        public AdmissionFailure failure() {
            return failure;
        }
    }

    public record ReplayResult(
            int attempted,
            int replayed,
            int failed,
            int retryableFailures,
            int permanentFailures,
            int pendingRecords) {}

    @FunctionalInterface
    interface SpoolEncryptor {
        byte[] encrypt(SecretKey key, String json) throws GeneralSecurityException;
    }

    @FunctionalInterface
    interface TemporaryWriter {
        void write(Path temporary, byte[] record) throws IOException;
    }

    @FunctionalInterface
    interface RecordMover {
        void move(Path temporary, Path target) throws IOException;
    }
}
