package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 720 (E7731–E7741). */
@Component
public class EnhancementBatchPhase720Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase720Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(720, 7731, 7741, 1277,
                List.of("E7731", "E7732", "E7733", "E7734", "E7735", "E7736", "E7737", "E7738", "E7739", "E7740", "E7741"));
    }
}
