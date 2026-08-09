package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 731 (E7852–E7862). */
@Component
public class EnhancementBatchPhase731Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase731Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(731, 7852, 7862, 1288,
                List.of("E7852", "E7853", "E7854", "E7855", "E7856", "E7857", "E7858", "E7859", "E7860", "E7861", "E7862"));
    }
}
