package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 526 (E5597–E5607). */
@Component
public class EnhancementBatchPhase526Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase526Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(526, 5597, 5607, 1083,
                List.of("E5597", "E5598", "E5599", "E5600", "E5601", "E5602", "E5603", "E5604", "E5605", "E5606", "E5607"));
    }
}
