package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 625 (E6686–E6696). */
@Component
public class EnhancementBatchPhase625Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase625Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(625, 6686, 6696, 1182,
                List.of("E6686", "E6687", "E6688", "E6689", "E6690", "E6691", "E6692", "E6693", "E6694", "E6695", "E6696"));
    }
}
