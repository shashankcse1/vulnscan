package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 665 (E7126–E7136). */
@Component
public class EnhancementBatchPhase665Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase665Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(665, 7126, 7136, 1222,
                List.of("E7126", "E7127", "E7128", "E7129", "E7130", "E7131", "E7132", "E7133", "E7134", "E7135", "E7136"));
    }
}
