package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 194 (E1980–E1990). */
@Component
public class EnhancementBatchPhase194Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase194Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(194, 1980, 1990, 725,
                List.of("E1980", "E1981", "E1982", "E1983", "E1984", "E1985", "E1986", "E1987", "E1988", "E1989", "E1990"));
    }
}
