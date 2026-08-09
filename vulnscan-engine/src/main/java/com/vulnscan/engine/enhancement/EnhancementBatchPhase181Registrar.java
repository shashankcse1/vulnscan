package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 181 (E1837–E1847). */
@Component
public class EnhancementBatchPhase181Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase181Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(181, 1837, 1847, 712,
                List.of("E1837", "E1838", "E1839", "E1840", "E1841", "E1842", "E1843", "E1844", "E1845", "E1846", "E1847"));
    }
}
