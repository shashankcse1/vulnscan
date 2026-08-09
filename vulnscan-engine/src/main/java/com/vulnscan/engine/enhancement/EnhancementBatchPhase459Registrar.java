package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 459 (E4860–E4870). */
@Component
public class EnhancementBatchPhase459Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase459Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(459, 4860, 4870, 1016,
                List.of("E4860", "E4861", "E4862", "E4863", "E4864", "E4865", "E4866", "E4867", "E4868", "E4869", "E4870"));
    }
}
