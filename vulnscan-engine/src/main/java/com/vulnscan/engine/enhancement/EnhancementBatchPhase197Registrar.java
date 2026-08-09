package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 197 (E2001–E2011). */
@Component
public class EnhancementBatchPhase197Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase197Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(197, 2001, 2011, 741,
                List.of("E2001", "E2002", "E2003", "E2004", "E2005", "E2006", "E2007", "E2008", "E2009", "E2010", "E2011"));
    }
}
