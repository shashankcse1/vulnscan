package com.vulnscan.engine.program;

import com.vulnscan.core.domain.WaiverReasonCode;
import com.vulnscan.core.entity.SuppressionEntity;
import com.vulnscan.core.repository.SuppressionRepository;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Exception / waiver register for CISO review (active, expiring, expired).
 */
@Service
public class ExceptionRegisterService {

    private final SuppressionRepository suppressionRepository;

    public ExceptionRegisterService(SuppressionRepository suppressionRepository) {
        this.suppressionRepository = suppressionRepository;
    }

    public Map<String, Object> register() {
        Instant now = Instant.now();
        Instant soon = now.plus(14, ChronoUnit.DAYS);
        List<Map<String, Object>> active = new ArrayList<>();
        List<Map<String, Object>> expiring = new ArrayList<>();
        List<Map<String, Object>> expired = new ArrayList<>();
        Map<String, Long> byCode = new TreeMap<>();

        for (SuppressionEntity s : suppressionRepository.findAll()) {
            WaiverReasonCode code = s.getReasonCode() == null ? WaiverReasonCode.OTHER : s.getReasonCode();
            byCode.merge(code.name(), 1L, Long::sum);
            Map<String, Object> row = row(s, code, now);
            Instant exp = s.getExpiresOn();
            if (exp != null && exp.isBefore(now)) {
                expired.add(row);
            } else if (exp != null && !exp.isAfter(soon)) {
                expiring.add(row);
                active.add(row);
            } else {
                active.add(row);
            }
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("active", active.size());
        out.put("expiring14d", expiring.size());
        out.put("expired", expired.size());
        out.put("byReasonCode", byCode);
        out.put("activeExceptions", active);
        out.put("expiringExceptions", expiring);
        out.put("expiredExceptions", expired);
        return out;
    }

    private static Map<String, Object> row(SuppressionEntity s, WaiverReasonCode code, Instant now) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", s.getId());
        m.put("fingerprint", s.getFingerprint());
        m.put("reasonCode", code.name());
        m.put("reason", s.getReason());
        m.put("ticket", s.getTicket());
        m.put("createdBy", s.getCreatedBy());
        m.put("createdAt", s.getCreatedAt());
        m.put("expiresOn", s.getExpiresOn());
        if (s.getExpiresOn() != null) {
            long days = ChronoUnit.DAYS.between(now, s.getExpiresOn());
            m.put("daysUntilExpiry", days);
            m.put("state", days < 0 ? "EXPIRED" : days <= 14 ? "EXPIRING" : "ACTIVE");
        } else {
            m.put("daysUntilExpiry", null);
            m.put("state", "ACTIVE");
        }
        return m;
    }
}
