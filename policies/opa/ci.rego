# Wave 44 — CI-focused OPA pack (no CRITICAL, no SECRET, max 5 HIGH)
package vulnscan.gate

default allow := false

critical_count := count([f | f := input.findings[_]; f.severity == "CRITICAL"])
high_count := count([f | f := input.findings[_]; f.severity == "HIGH"])
secret_count := count([f | f := input.findings[_]; f.category == "SECRET"])

allow if {
  critical_count == 0
  secret_count == 0
  high_count <= 5
}

violations contains msg if {
  critical_count > 0
  msg := sprintf("Critical findings %d exceed max 0 (ci pack)", [critical_count])
}

violations contains msg if {
  secret_count > 0
  msg := sprintf("Secrets blocked in CI count=%d", [secret_count])
}

violations contains msg if {
  high_count > 5
  msg := sprintf("HIGH findings %d exceed CI max 5", [high_count])
}
