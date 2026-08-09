package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 191 (E1947–E1957). */
@Component
public class EnhancementBatchPhase191Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase191Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(191, 1947, 1957, 722,
                List.of("E1947", "E1948", "E1949", "E1950", "E1951", "E1952", "E1953", "E1954", "E1955", "E1956", "E1957"));
    }
}
