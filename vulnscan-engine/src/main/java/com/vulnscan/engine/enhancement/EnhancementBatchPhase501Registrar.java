package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 501 (E5322–E5332). */
@Component
public class EnhancementBatchPhase501Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase501Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(501, 5322, 5332, 1058,
                List.of("E5322", "E5323", "E5324", "E5325", "E5326", "E5327", "E5328", "E5329", "E5330", "E5331", "E5332"));
    }
}
