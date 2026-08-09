package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 179 (E1815–E1825). */
@Component
public class EnhancementBatchPhase179Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase179Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(179, 1815, 1825, 710,
                List.of("E1815", "E1816", "E1817", "E1818", "E1819", "E1820", "E1821", "E1822", "E1823", "E1824", "E1825"));
    }
}
