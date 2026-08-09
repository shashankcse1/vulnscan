package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 394 (E4145–E4155). */
@Component
public class EnhancementBatchPhase394Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase394Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(394, 4145, 4155, 951,
                List.of("E4145", "E4146", "E4147", "E4148", "E4149", "E4150", "E4151", "E4152", "E4153", "E4154", "E4155"));
    }
}
