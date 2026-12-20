# CYBNEXIS
### Advanced Network Intrusion Detection, Cyber Threat Intelligence & Digital Forensics System

> **Academic Project — DSA Semester Project**  
> Department of Cyber Security · Shifa Tameer-e-Millat University  
> All detections are **potential threats** based on simulated events and configured rules — not confirmed attacks.

---

## Quick Start

### Central service foundation (Phase 2)

The central service is independent of the Swing/Ant application:

```powershell
cd central-service
mvn clean test
mvn clean package
java -jar target\cybnexis-central-service-0.1.0-SNAPSHOT.jar --spring.profiles.active=dev
```

See [central-service/README.md](central-service/README.md) for configuration and
health endpoint details, [ipfix-collector/README.md](ipfix-collector/README.md)
for collector builds (`mvn package`, `mvn -Pnetflow-v9 package`, `mvn -Psyslog package`),
and [docs/CYBNEXIS-FINAL-RELEASE-REPORT.md](docs/CYBNEXIS-FINAL-RELEASE-REPORT.md)
for the Batch 32 consolidated local-development release qualification report.

### Prerequisites
| Requirement | Version |
|---|---|
| Java JDK | 17+ (desktop), 21+ (central service and collectors) |
| Apache Maven | 3.9+ (desktop, central service and collectors) |
| Apache Ant | 1.10+ (optional compatibility wrapper) |
| MySQL | 8.4 LTS (or validated MariaDB 10.4.32) |
| NetBeans IDE | 18+ (optional, for IDE workflow) |

The desktop uses JavaFX 21 FXML and CSS. Maven resolves JavaFX platform
libraries; no JavaFX SDK or native library needs to be copied into `lib/`.

### 1 — Resolve Project Libraries

The desktop's Maven build resolves JavaFX, MySQL Connector/J, OpenPDF, and
Bouncy Castle from the versions declared in `pom.xml`. Do not manually add
duplicate JARs to `lib/`; NetBeans should open the Maven project and resolve its
dependencies. PDF report generation falls back to a `.txt` report if the PDF
library is unavailable.

### 2 — Configure the Central Backend

The desktop launcher is central-only. It does not initialize the local MariaDB
repositories, authenticate against local database accounts, or fall back to
LEGACY mode. Configure the central service and an approved HTTPS OIDC provider
before signing in:

Configure `CYBNEXIS_BACKEND_MODE`, `CYBNEXIS_CENTRAL_ENABLED`, and
`CYBNEXIS_CENTRAL_API_URL` from the approved deployment. Set
`CYBNEXIS_OIDC_DESKTOP_ENABLED`, `CYBNEXIS_OIDC_ISSUER`,
`CYBNEXIS_OIDC_AUTHORIZATION_ENDPOINT`, `CYBNEXIS_OIDC_TOKEN_ENDPOINT`,
`CYBNEXIS_OIDC_JWK_SET_URI`, `CYBNEXIS_OIDC_CLIENT_ID`, and
`CYBNEXIS_OIDC_AUDIENCE` only from the owner-approved provider's
`/.well-known/openid-configuration` metadata and native-client registration.
The desktop fetches discovery metadata from the configured issuer and rejects
issuer or endpoint mismatches, providers that do not advertise Authorization
Code or PKCE S256, and non-HTTPS endpoints before opening the browser. Do not
configure a client secret. The loopback redirect is bound to
`127.0.0.1:<ephemeral-port>/cybnexis/callback`; the provider must support native
loopback redirects and the client uses the identical redirect URI for the
authorization and token requests.

Do not put credentials or tokens in source or packaged properties. Without
valid API and OIDC settings, the desktop remains visibly
`CENTRAL - UNAVAILABLE` and central operations stay disabled. The JavaFX/FXML
workspace exposes Overview, Network Monitor, Alerts, Incidents, Threat
Intelligence, Forensics, Graph Analysis, Audit Log, Reports, Blocklist, and
Administration. Threat Intelligence is a read-only summary of source IPs
observed in Central events; it does not invent reputation scores or promote
provenance. Blocklist is explicitly unavailable: simulation and host/firewall
actions remain disabled, and no Central blocklist API is configured here.
Administration shows the signed-in identity and role boundary; user lifecycle
remains provider-managed, with no local account or password-reset workflow.
These unavailable capabilities do not fall back to the retained legacy Swing
panels or local database.

The FXML graph screen retains Central event/detection graph construction plus
BFS/DFS traversal and clear-view controls. Forensics exports a Central event
snapshot with a SHA-256 sidecar and can verify the selected snapshot; the hash
demonstrates file integrity only, not event-source authenticity. Reports
support severity/status/date filtering and CSV/PDF exports from Central
records, including an aggregate PDF summary.

No local database URL is packaged for desktop startup. `CYBNEXIS_DB_*` remains
reserved for optional repository tests and legacy tooling, not for the
central-only desktop.

### 3 — Build and Run

The desktop is the nested Maven JavaFX project at
`CYBNEXIS/src/CYBNEXIS/` (the folder containing `pom.xml`). In NetBeans choose
**File → Open Project** and select that folder, not the outer workspace folder
containing the legacy Ant `nbproject/`. Select `com.cybnexis.AppLauncher` as
the main class if the IDE does not detect it automatically.

In the imported NetBeans project, **Run Project (F6)** uses the Ant wrapper's
`run` target, which delegates to Maven's `javafx:run`. Compile-on-save is off
so the IDE does not try to build JavaFX without Maven-managed dependencies.

**Using Maven (recommended):**
```bash
mvn test
mvn javafx:run
```

**Using the Ant compatibility wrapper:**
```bash
ant test
ant run
```

The Ant wrapper delegates to Maven and does not delete `build/` or `dist/`
when compiling or running. `mvn clean` removes only Maven's `target/` output.

**Package the desktop JAR:**
```bash
mvn package
```

Use the JavaFX Maven goal to run the application; the ordinary JAR is not a
self-contained JavaFX distribution.

**Run MySQL repository integration tests** (only against an isolated `cybnexis_test` database):

These opt-in tests use the `CYBNEXIS_DB_*` variables; the desktop launcher
does not.

```bash
$env:CYBNEXIS_DB_URL="jdbc:mysql://localhost:3306/cybnexis_test?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&createDatabaseIfNotExist=true"
$env:CYBNEXIS_DB_USERNAME="cybnexis_test"
$env:CYBNEXIS_DB_PASSWORD="your-test-password"
$env:CYBNEXIS_RUN_DB_TESTS="true"
ant test-db
```

These connections require a MySQL certificate trusted by the Java runtime and
whose SAN matches `localhost`. Keep `sslMode=VERIFY_IDENTITY`; do not lower TLS
verification to work around a certificate error.

### 4 — Central Sign-in

Use the desktop's **Sign in to Central** control to authenticate through the
configured OIDC provider. Local database accounts and first-run administrator
setup are not used by the desktop launcher.

---

## Project Structure

```
CYBNEXIS/
├── pom.xml                 Maven JavaFX desktop build
├── build.xml               Optional Ant-to-Maven compatibility wrapper
├── nbproject/              NetBeans project metadata
├── src/
│   ├── config.properties   Database and threshold configuration
│   └── com/cybnexis/
│       ├── dsa/            Custom data structures (LinkedList, Queue, Stack,
│       │                   Heap, BST, Trie, Graph, BFS, DFS, MergeSort, SlidingWindow)
│       ├── model/          Domain models and enums
│       ├── repository/     JDBC data-access layer
│       ├── service/        Business logic services
│       ├── detection/      Detection rule engines
│       ├── intelligence/   Threat scoring, graph analysis
│       ├── forensics/      Evidence collection, SHA-256, timeline
│       ├── response/       Alert and blocklist management
│       ├── admin/          Audit logging, reporting
│       └── ui/             JavaFX FXML workspace and retained legacy Swing code
├── src/main/resources/
│   └── com/cybnexis/ui/fx/ FXML views and light-theme stylesheet
├── sql/
│   └── schema.sql          Full MySQL schema (auto-applied on first run)
├── test/                   Deterministic unit and optional MySQL integration tests
├── lib/                    Legacy/manual JAR location; Maven desktop does not need copies here
├── evidence/               Created at runtime — stores collected evidence files
├── reports/                Created at runtime — stores exported reports
└── docs/
    ├── memory.md           Project context and status
    ├── architecture.md     Full technical architecture
    └── implementation_plan.md  Phase-by-phase plan
```

---

## Features

### Subsystem A — Network Monitoring & Intrusion Detection
- **Live event stream** from configurable named scenarios (Normal, Brute Force, Port Scan, DDoS, SQL Injection, Mixed)
- **Brute-force detection** — SlidingWindow + HashMap per source IP
- **Port-scan detection** — distinct-port counting per source IP within a time window
- **DDoS pattern detection** — per-source and global request-rate thresholds
- **SQL injection detection** — custom Trie signature matching on HTTP parameters
- **Suspicious IP detection** — per-IP history via custom LinkedList + reputation cache
- **Access policy detection** — restricted port / protocol violation rules

### Subsystem B — Threat Intelligence & Analysis
- **IP Reputation database** — HashMap-backed, persisted in MySQL
- **Weighted threat scoring** — configurable frequency / severity / reputation / category weights
- **MaxHeap + BST** — O(1) top-threat access and range queries
- **Attack Relationship Graph** — Java 2D canvas with BFS and DFS traversal highlighting
- **Historical analytics** — per-IP detection trends

### Subsystem C — Security Response & Incident Management
- **Alert lifecycle** — New → Acknowledged → Linked → Closed
- **MaxHeap (severity) + MinHeap (time)** — highest-priority and oldest-unacknowledged access
- **Incident workflow** — Open → Investigating → Resolved → Closed
- **Simulated IP blocklist** — CyberStack-backed undo of last action (no real firewall)

### Subsystem D — Digital Forensics
- **Evidence collection** — from events or free-text, written to protected files
- **SHA-256 integrity verification** — Java MessageDigest (FIPS 180-4) — integrity only
- **Investigation timeline** — MergeSort by timestamp
- **Investigation steps** — CyberStack push/pop history

### Subsystem E — Administration & Reporting
- **Role-based access** — Admin and Analyst (enforced in service layer)
- **Secure passwords** — PBKDF2-HMAC-SHA-256; legacy salted SHA-256 hashes are upgraded on successful authentication
- **Audit log** — all admin actions recorded
- **CSV export** — alerts, incidents, audit log
- **PDF / text report** — summary report via OpenPDF

---

## Custom DSA — Where Each Structure Is Used

| Structure | Package | Used For |
|---|---|---|
| `CyberLinkedList` | `dsa` | Per-IP event history, alert lists |
| `CyberQueue` | `dsa` | Event buffer (FIFO), BFS frontier |
| `CyberStack` | `dsa` | Blocklist undo, DFS, timeline steps |
| `CyberMaxHeap` | `dsa` | Highest-severity alert in O(1) |
| `CyberMinHeap` | `dsa` | Oldest unacknowledged alert in O(1) |
| `CyberBST` | `dsa` | Threat score range queries, ordered listing |
| `CyberTrie` | `dsa` | SQL injection signature matching |
| `CyberGraph` | `dsa` | IP / event / host relationship graph |
| `BFSTraversal` | `dsa` | Level-order neighbour expansion from chosen IP |
| `DFSTraversal` | `dsa` | Deep chain traversal, path finding |
| `MergeSort` | `dsa` | Stable O(n log n) sort for reports and timelines |
| `SlidingWindow` | `dsa` | Time-bounded event counters for all detectors |

---

## Configuration Reference (`src/config.properties`)

```properties
# Repository/test tooling only; not used by the desktop launcher
db.url=jdbc:mysql://localhost:3306/cybnexis?serverTimezone=UTC&sslMode=VERIFY_IDENTITY&createDatabaseIfNotExist=true
db.username=cybnexis_app

# Brute-force: 5 failures in 60 seconds
bruteforce.threshold=5
bruteforce.window.seconds=60

# Port scan: 15 distinct ports in 30 seconds
portscan.threshold=15
portscan.window.seconds=30

# DDoS: 100 requests in 10 seconds (single source)
ddos.single.threshold=100
ddos.single.window.seconds=10

# Scoring weights (must sum to 1.0)
score.weight.frequency=0.30
score.weight.severity=0.35
score.weight.reputation=0.25
score.weight.category=0.10

# Classification thresholds (0-100 score)
classify.critical=80
classify.high=60
classify.medium=40
```

---

## Academic Notes

- All network events are **simulated** — no real network traffic is captured or monitored.
- Detection results are labelled **"potential threat"** throughout the application.
- IP blocking is **entirely simulated** inside the application — no OS or firewall rules are modified.
- SHA-256 verifies **file integrity only** — it does not prove authenticity or legal admissibility.
- Signature-based detection (Trie) can produce **false positives** and does not replace a WAF or secure application testing.
