# Security Policy

## Scope

This repository documents and validates bidirectional PostgreSQL `SECURITY DEFINER` triggers that project canonical domain RBAC tables into JWT `app_metadata`, paired with an Edge claim verifier and revision-counter staleness checks.

## Supported Versions

Only the current tip of the `main` branch receives security updates.

## Reporting a Vulnerability

Do not post SQL privilege-escalation paths (for example, `search_path` hijacking or public execute exposure on `SECURITY DEFINER` routines), RLS tenant isolation bypasses, or claim-verification bugs in public issues.

Submit private reports via GitHub Private Vulnerability Reporting, `frds3445@gmail.com`, or `security@kalopsia.me` with PostgreSQL version, schema snippet, and reproduction steps.

Initial acknowledgement occurs within 72 hours, and validated fixes are released with regression tests before public disclosure.
