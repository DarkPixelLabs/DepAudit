# DepAudit

Maven dependency vulnerability scanner powered by [OSV.dev](https://osv.dev). Upload a Maven `pom.xml` or scan the root POM of a public GitHub repository, then inspect findings in a React dashboard.

## Features
- Upload a POM (maximum 1 MB) or scan a public GitHub repository.
- Resolve Maven properties and locally declared dependencyManagement versions; unresolved versions remain visible.
- Batch OSV Maven ecosystem lookups with two retries and graceful upstream error handling.
- Persist scan history; view severity summaries, expand findings, filter dependencies, and export JSON.
- Java 17 / Spring Boot API, MySQL persistence, H2 test profile, and React / Vite UI.

## Architecture
```text
React dashboard -> Spring Boot REST API -> Secure POM parser -> OSV.dev querybatch
                                            |                 |
                                            +---- JPA --------+
                                                  |
                                                MySQL
```

## Requirements
Java 17+, Maven 3.9+, Node.js 20+, MySQL 8+ (or Docker Compose).

## Run
1. Start MySQL: `docker compose up -d mysql`.
2. Backend: `cd backend && mvn spring-boot:run`.
3. Frontend: `cd frontend && npm install && npm run dev`.
4. Open http://localhost:5173. Set `VITE_API_URL` if the API is not at http://localhost:8080/api.

Database settings: `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`. Run backend tests with `mvn -f backend/pom.xml test -Dspring.profiles.active=test`.

## API
| Method | Endpoint | Description |
|---|---|---|
| POST | /api/scans/upload | Multipart upload field `file` |
| POST | /api/scans/github | JSON `{"repoUrl":"https://github.com/owner/repo"}` |
| GET | /api/scans | Scan history |
| GET | /api/scans/{id} | Full scan report |
| DELETE | /api/scans/{id} | Delete report |

Swagger UI: http://localhost:8080/swagger-ui.html

## Screenshots
_Add dashboard screenshots here._

## Security and limitations
The GitHub scanner accepts canonical HTTPS `github.com/{owner}/{repo}` URLs and fetches only root `pom.xml` from `main`, then `master`; it never clones or executes repository code. XML parsing disables DTD and external entities. Local POM properties and local dependencyManagement are supported. Remote parent POM/BOM inheritance, transitive dependency resolution, multi-module projects, and standards-complete CVSS vector scoring are not implemented. CVSS score remains null unless OSV supplies a numeric score.

## Future improvements
Remote parent/BOM and transitive resolution, full CVSS v3/v4 scoring, multi-module scanning, authentication, background jobs, SBOM export, and CI integrations.
