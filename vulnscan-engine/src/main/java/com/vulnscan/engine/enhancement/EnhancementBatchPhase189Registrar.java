package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 189 (E1925–E1935). */
@Component
public class EnhancementBatchPhase189Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase189Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(189, 1925, 1935, 720,
                List.of("E1925", "E1926", "E1927", "E1928", "E1929", "E1930", "E1931", "E1932", "E1933", "E1934", "E1935"));
    }
}
