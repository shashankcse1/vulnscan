package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 408 (E4299–E4309). */
@Component
public class EnhancementBatchPhase408Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase408Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(408, 4299, 4309, 965,
                List.of("E4299", "E4300", "E4301", "E4302", "E4303", "E4304", "E4305", "E4306", "E4307", "E4308", "E4309"));
    }
}
