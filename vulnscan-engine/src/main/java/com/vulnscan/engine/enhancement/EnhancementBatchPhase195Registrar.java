package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 195 (E1991–E2000). */
@Component
public class EnhancementBatchPhase195Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase195Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(195, 1991, 2000, 726,
                List.of("E1991", "E1992", "E1993", "E1994", "E1995", "E1996", "E1997", "E1998", "E1999", "E2000"));
    }
}
