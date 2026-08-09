package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 411 (E4332–E4342). */
@Component
public class EnhancementBatchPhase411Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase411Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(411, 4332, 4342, 968,
                List.of("E4332", "E4333", "E4334", "E4335", "E4336", "E4337", "E4338", "E4339", "E4340", "E4341", "E4342"));
    }
}
