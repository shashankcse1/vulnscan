package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 406 (E4277–E4287). */
@Component
public class EnhancementBatchPhase406Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase406Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(406, 4277, 4287, 963,
                List.of("E4277", "E4278", "E4279", "E4280", "E4281", "E4282", "E4283", "E4284", "E4285", "E4286", "E4287"));
    }
}
