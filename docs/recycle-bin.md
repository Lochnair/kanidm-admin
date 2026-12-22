# Recycle-bin inspection and restoration

Recycle Bin lists entries visible to the current operator, supports filtering and sorting, and classifies entries conservatively as person, group, service account, OAuth2 client, or other. Detail pages are read-only. No permanent-delete operation exists.

Restoration requires recent reauthentication, CSRF and Origin validation, audit preflight, and typed confirmation matching the entry name or UUID. After revival, known categories redirect to their normal detail page; unknown categories return to the recycle-bin list. Restoring an entry may restore references or permissions according to Kanidm behavior, so privileged entries require the same operational care as creating them.

## Kanidm 1.12.4 method discrepancy

The pinned generated OpenAPI document declares `POST /v1/recycle_bin`. This is a Kanidm schema-generation/annotation defect (present since 1.10.3 and still in 1.12.4). The tagged runtime router registers GET, the official Rust client sends GET, and the tagged server lifecycle test exercises that client. This panel therefore sends only:

```
GET /v1/recycle_bin
```

There is no POST-first attempt and no GET/POST fallback. Detail remains `GET /v1/recycle_bin/{id}` and revival remains `POST /v1/recycle_bin/{id}/_revive`.
