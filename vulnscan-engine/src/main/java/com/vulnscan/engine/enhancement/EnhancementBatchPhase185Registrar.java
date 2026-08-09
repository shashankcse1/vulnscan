package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 185 (E1881–E1891). */
@Component
public class EnhancementBatchPhase185Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase185Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(185, 1881, 1891, 716,
                List.of("E1881", "E1882", "E1883", "E1884", "E1885", "E1886", "E1887", "E1888", "E1889", "E1890", "E1891"));
    }
}
