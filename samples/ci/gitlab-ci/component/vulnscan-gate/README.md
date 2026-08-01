# VulnScan GitLab CI Component (Wave 36)

OPA + YAML quality-gate component for merge requests and default branch.

## Include

```yaml
include:
  - local: samples/ci/gitlab-ci/component/vulnscan-gate/template.yml
    inputs:
      vulnscan_url: https://vulnscan.example
      gate_policy: release
      opa_policy: release
      use_opa: "true"
```

Set CI/CD variable `VULNSCAN_API_KEY` (or a hashed API token from `POST /api/v1/api-tokens`).
