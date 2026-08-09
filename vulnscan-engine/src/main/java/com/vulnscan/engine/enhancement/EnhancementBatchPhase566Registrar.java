package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 566 (E6037–E6047). */
@Component
public class EnhancementBatchPhase566Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase566Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(566, 6037, 6047, 1123,
                List.of("E6037", "E6038", "E6039", "E6040", "E6041", "E6042", "E6043", "E6044", "E6045", "E6046", "E6047"));
    }
}
