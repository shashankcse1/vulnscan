package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 190 (E1936–E1946). */
@Component
public class EnhancementBatchPhase190Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase190Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(190, 1936, 1946, 721,
                List.of("E1936", "E1937", "E1938", "E1939", "E1940", "E1941", "E1942", "E1943", "E1944", "E1945", "E1946"));
    }
}
