package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 658 (E7049–E7059). */
@Component
public class EnhancementBatchPhase658Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase658Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(658, 7049, 7059, 1215,
                List.of("E7049", "E7050", "E7051", "E7052", "E7053", "E7054", "E7055", "E7056", "E7057", "E7058", "E7059"));
    }
}
