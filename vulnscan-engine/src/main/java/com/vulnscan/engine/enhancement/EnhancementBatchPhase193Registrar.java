package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 193 (E1969–E1979). */
@Component
public class EnhancementBatchPhase193Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase193Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(193, 1969, 1979, 724,
                List.of("E1969", "E1970", "E1971", "E1972", "E1973", "E1974", "E1975", "E1976", "E1977", "E1978", "E1979"));
    }
}
