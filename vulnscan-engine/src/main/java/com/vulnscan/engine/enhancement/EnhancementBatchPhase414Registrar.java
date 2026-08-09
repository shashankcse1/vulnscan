package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 414 (E4365–E4375). */
@Component
public class EnhancementBatchPhase414Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase414Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(414, 4365, 4375, 971,
                List.of("E4365", "E4366", "E4367", "E4368", "E4369", "E4370", "E4371", "E4372", "E4373", "E4374", "E4375"));
    }
}
