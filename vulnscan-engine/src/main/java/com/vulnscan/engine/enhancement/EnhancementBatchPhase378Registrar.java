package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 378 (E3969–E3979). */
@Component
public class EnhancementBatchPhase378Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase378Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(378, 3969, 3979, 935,
                List.of("E3969", "E3970", "E3971", "E3972", "E3973", "E3974", "E3975", "E3976", "E3977", "E3978", "E3979"));
    }
}
