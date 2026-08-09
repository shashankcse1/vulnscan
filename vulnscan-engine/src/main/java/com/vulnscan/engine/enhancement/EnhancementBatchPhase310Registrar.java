package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 310 (E3221–E3231). */
@Component
public class EnhancementBatchPhase310Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase310Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(310, 3221, 3231, 867,
                List.of("E3221", "E3222", "E3223", "E3224", "E3225", "E3226", "E3227", "E3228", "E3229", "E3230", "E3231"));
    }
}
