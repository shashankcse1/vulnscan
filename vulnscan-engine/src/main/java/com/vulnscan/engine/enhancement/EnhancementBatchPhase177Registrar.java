package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 177 (E1793–E1803). */
@Component
public class EnhancementBatchPhase177Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase177Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(177, 1793, 1803, 708,
                List.of("E1793", "E1794", "E1795", "E1796", "E1797", "E1798", "E1799", "E1800", "E1801", "E1802", "E1803"));
    }
}
