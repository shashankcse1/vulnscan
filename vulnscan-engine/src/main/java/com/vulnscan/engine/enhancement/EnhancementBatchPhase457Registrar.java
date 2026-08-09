package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 457 (E4838–E4848). */
@Component
public class EnhancementBatchPhase457Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase457Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(457, 4838, 4848, 1014,
                List.of("E4838", "E4839", "E4840", "E4841", "E4842", "E4843", "E4844", "E4845", "E4846", "E4847", "E4848"));
    }
}
