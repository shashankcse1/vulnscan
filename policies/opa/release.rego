# Wave 36 — OPA/Rego quality gate (release)
# Input shape: { "findings": [ { "severity": "CRITICAL|HIGH|...", "category": "SECRET|..." } ] }
package vulnscan.gate

default allow := false

critical_count := count([f | f := input.findings[_]; f.severity == "CRITICAL"])
secret_count := count([f | f := input.findings[_]; f.category == "SECRET"])
malicious_count := count([f | f := input.findings[_]; f.category == "MALICIOUS_PACKAGE"])

allow if {
  critical_count == 0
  secret_count == 0
  malicious_count == 0
}

violations contains msg if {
  critical_count > 0
  msg := sprintf("Critical findings %d exceed max 0", [critical_count])
}

violations contains msg if {
  secret_count > 0
  msg := sprintf("Forbidden category SECRET count=%d", [secret_count])
}

violations contains msg if {
  malicious_count > 0
  msg := sprintf("Forbidden category MALICIOUS_PACKAGE count=%d", [malicious_count])
}
