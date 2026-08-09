package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 174 (E1760–E1770). */
@Component
public class EnhancementBatchPhase174Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase174Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(174, 1760, 1770, 705,
                List.of("E1760", "E1761", "E1762", "E1763", "E1764", "E1765", "E1766", "E1767", "E1768", "E1769", "E1770"));
    }
}
