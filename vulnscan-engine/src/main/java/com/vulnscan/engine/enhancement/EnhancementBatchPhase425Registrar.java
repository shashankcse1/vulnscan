package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 425 (E4486–E4496). */
@Component
public class EnhancementBatchPhase425Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase425Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(425, 4486, 4496, 982,
                List.of("E4486", "E4487", "E4488", "E4489", "E4490", "E4491", "E4492", "E4493", "E4494", "E4495", "E4496"));
    }
}
