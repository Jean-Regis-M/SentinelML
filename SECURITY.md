# SentinelML Security Policy & Vulnerability Protocol

As a core kernel and userspace system security platform, SentinelML maintains strict standards of execution integrity.

---

## 1. Supported Platform Versions

We actively maintain and backport security patches to the following release tags:

| Version | Supported | Patch Lifespan |
| :--- | :---: | :--- |
| **v1.2.0-eBPF** | Yes (Active) | Core Backports |
| **v1.1.0** | Yes | Critical-only |
| **v1.0.x** | Yes | Critical-only |
| **v0.9.x** | No | End-Of-Life |

---

## 2. Reporting Vulnerabilities

**Please DO NOT open public GitHub issues for suspected security bugs.** Public disclosures expose active Kubernetes ML training clusters immediately.

Instead, please report issues by contacting our security engineering group:
*   Email: **security@sentinelml.io**
*   Target PGP Key: `F50A 1B89 92C0 EE45`

*Expect response verification within 24 hours.*

---

## 3. Disclosures and Fix Schedule
1. **Response Triaging**: Our core maintainers will evaluate the report context on isolated test nodes.
2. **Patch Compilation**: We compile targeted fixes for affected trace modules within 7-14 days.
3. **Disclosure Policy**: Suspected vulnerabilities follow standard **90-day responsible disclosure bounds** before details are made public.
