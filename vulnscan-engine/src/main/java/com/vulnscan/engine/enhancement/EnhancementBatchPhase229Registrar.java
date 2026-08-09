package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 229 (E2353–E2363). */
@Component
public class EnhancementBatchPhase229Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase229Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(229, 2353, 2363, 773,
                List.of("E2353", "E2354", "E2355", "E2356", "E2357", "E2358", "E2359", "E2360", "E2361", "E2362", "E2363"));
    }
}
