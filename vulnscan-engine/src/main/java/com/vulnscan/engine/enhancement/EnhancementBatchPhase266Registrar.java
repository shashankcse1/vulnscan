package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 266 (E2760–E2770). */
@Component
public class EnhancementBatchPhase266Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase266Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(266, 2760, 2770, 810,
                List.of("E2760", "E2761", "E2762", "E2763", "E2764", "E2765", "E2766", "E2767", "E2768", "E2769", "E2770"));
    }
}
