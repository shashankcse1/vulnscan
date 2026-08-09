package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 635 (E6796–E6806). */
@Component
public class EnhancementBatchPhase635Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase635Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(635, 6796, 6806, 1192,
                List.of("E6796", "E6797", "E6798", "E6799", "E6800", "E6801", "E6802", "E6803", "E6804", "E6805", "E6806"));
    }
}
