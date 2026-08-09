package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 435 (E4596–E4606). */
@Component
public class EnhancementBatchPhase435Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase435Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(435, 4596, 4606, 992,
                List.of("E4596", "E4597", "E4598", "E4599", "E4600", "E4601", "E4602", "E4603", "E4604", "E4605", "E4606"));
    }
}
