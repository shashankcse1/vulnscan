# Wave 36 — OPA/Rego quality gate (strict): fail HIGH+ and unsigned provenance
package vulnscan.gate

default allow := false

high_or_above := count([f |
  f := input.findings[_]
  f.severity == "CRITICAL" || f.severity == "HIGH"
])

secret_count := count([f | f := input.findings[_]; f.category == "SECRET"])
unsigned_count := count([f |
  f := input.findings[_]
  f.category == "PROVENANCE"
  contains(lower(f.subCategory), "unsigned")
])

allow if {
  high_or_above == 0
  secret_count == 0
  unsigned_count == 0
}

violations contains msg if {
  high_or_above > 0
  msg := sprintf("HIGH+ findings %d (strict gate)", [high_or_above])
}

violations contains msg if {
  secret_count > 0
  msg := sprintf("Secrets present count=%d", [secret_count])
}

violations contains msg if {
  unsigned_count > 0
  msg := sprintf("Unsigned images blocked count=%d", [unsigned_count])
}
