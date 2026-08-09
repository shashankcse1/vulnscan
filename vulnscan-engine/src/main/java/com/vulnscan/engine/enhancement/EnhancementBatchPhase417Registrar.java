package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 417 (E4398–E4408). */
@Component
public class EnhancementBatchPhase417Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase417Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(417, 4398, 4408, 974,
                List.of("E4398", "E4399", "E4400", "E4401", "E4402", "E4403", "E4404", "E4405", "E4406", "E4407", "E4408"));
    }
}
