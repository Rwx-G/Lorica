# Lorica Brownfield Enhancement Architecture

**Author:** Romain G.
**Date:** 2026-03-28
**Status:** Draft
**Version:** 1.0

---

This document outlines the architectural approach for transforming Cloudflare's Pingora framework into Lorica, a dashboard-first, self-administered reverse proxy product. Its primary goal is to serve as the guiding architectural blueprint for AI-driven development of new features while ensuring seamless integration with the existing Pingora proxy engine.

**Relationship to Existing Architecture:**
This document supplements the Pingora framework architecture by defining how new product components (API, dashboard, config state, worker isolation, WAF) integrate with the existing proxy engine. Where conflicts arise between new patterns and Pingora's framework design, this document provides guidance on maintaining proxy engine integrity while building the product layer.

## Sections

- [Introduction](./introduction.md)
- [Enhancement Scope and Integration Strategy](./enhancement-scope-and-integration-strategy.md)
- [Tech Stack](./tech-stack.md)
- [Data Models and Schema Changes](./data-models-and-schema-changes.md)
- [Component Architecture](./component-architecture.md)
- [API Design and Integration](./api-design-and-integration.md)
- [Source Tree](./source-tree.md)
- [Infrastructure and Deployment](./infrastructure-and-deployment.md)
- [Coding Standards](./coding-standards.md)
- [Testing Strategy](./testing-strategy.md)
- [Security Integration](./security-integration.md)
- [Checklist Results Report](./checklist-results-report.md)
- [Next Steps](./next-steps.md)

### Design deep-dives (added after the v1.0 blueprint)

- [Worker Shared State](./worker-shared-state.md)
- [Bot Protection](./bot-protection.md)
- [Certificate Resolver](./cert-resolver.md)
- [Traffic History](./traffic-history.md)

### Planes added after the v1.0 blueprint

- Cluster plane (v1.7.0), automation plane (v1.8.0) and the management MCP server on top of it (v1.9.0): placed in [Component Architecture](./component-architecture.md) and [API Design and Integration](./api-design-and-integration.md), with their security controls summarised in [Security Integration](./security-integration.md). The user-facing references are `docs/cluster.md`, `docs/automation.md` and `docs/mcp.md`.
- AD CS enrollment (v1.10.0, `lorica-adcs`) and layer-4 streams (v1.11.0, `lorica-stream`), and the fleet runtime moved into `lorica-fleet` (v1.11.0): placed in [Component Architecture](./component-architecture.md) and [Source Tree](./source-tree.md), the stream plane's controls in [Security Integration](./security-integration.md) and its shared state in [Worker Shared State](./worker-shared-state.md). The user-facing references are `docs/adcs.md` and `docs/streams.md`.
