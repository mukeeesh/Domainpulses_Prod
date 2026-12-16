# DomainPulses
### Domain Monitoring, Reputation & SSL Intelligence Platform

![DomainPulses](https://img.shields.io/badge/DomainPulses-Domain%20Intelligence-2563eb?style=for-the-badge)
![React](https://img.shields.io/badge/React-TypeScript-blue?logo=react)
![Vite](https://img.shields.io/badge/Vite-7.x-646CFF?logo=vite)
![Supabase](https://img.shields.io/badge/Backend-Supabase-3ECF8E?logo=supabase)

**DomainPulses** is a domain monitoring and security intelligence platform designed to help individuals and organizations monitor domain availability, identify potential security risks, track SSL certificate health, and gain visibility into their external digital assets through a centralized dashboard.

The platform combines availability monitoring, domain intelligence, SSL analysis, and reputation checks to provide a consolidated view of domain health and security posture.

**Production Website:** https://domainpulses.com

---

## Key Features

### 1. Domain Availability Monitoring
- Monitor multiple domains from a centralized dashboard.
- Perform individual and bulk domain checks.
- Track domain availability and HTTP response status.
- Monitor response times and historical check information.
- Identify online, offline, and unknown domain statuses.
- Support scheduled monitoring and manual checks.

### 2. Domain Intelligence
- Retrieve domain registration information.
- Monitor registration and expiration dates.
- Identify domain registrar information.
- Detect parked and potentially for-sale domains.
- Display additional domain intelligence where available.

### 3. SSL Certificate Monitoring
- Monitor SSL certificate validity.
- Track certificate expiration dates.
- Identify certificates approaching expiration.
- Display remaining certificate validity.
- Provide visibility into SSL health.

### 4. Threat Intelligence & Reputation
- Integrate domain reputation intelligence.
- Identify potentially malicious or suspicious domains.
- Provide reputation indicators.
- Support threat intelligence enrichment through external API integrations.

### 5. Dashboard & Reporting
- Centralized domain monitoring dashboard.
- Online, offline, and unknown domain statistics.
- Domain search and filtering.
- Bulk domain selection and management.
- CSV and Excel report exports.
- Domain-level monitoring information.

### 6. User Authentication & Management
- User registration and login.
- Supabase-based authentication.
- User-specific domain monitoring.
- Account-level domain visibility.
- Subscription and account management capabilities.

---

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React |
| Programming Language | TypeScript |
| Build Tool | Vite |
| Styling | Tailwind CSS |
| Backend | Supabase |
| Database | PostgreSQL |
| Authentication | Supabase Auth |
| Serverless Backend | Supabase Edge Functions |
| Domain Intelligence | External API integrations |
| Development | Antigravity / Bolt |

---

## Architecture

DomainPulses uses a frontend and serverless backend architecture.

```text
                 USER
                   |
                   v
