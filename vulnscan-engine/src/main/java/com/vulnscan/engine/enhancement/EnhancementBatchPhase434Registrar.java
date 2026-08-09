package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 434 (E4585–E4595). */
@Component
public class EnhancementBatchPhase434Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase434Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(434, 4585, 4595, 991,
                List.of("E4585", "E4586", "E4587", "E4588", "E4589", "E4590", "E4591", "E4592", "E4593", "E4594", "E4595"));
    }
}
