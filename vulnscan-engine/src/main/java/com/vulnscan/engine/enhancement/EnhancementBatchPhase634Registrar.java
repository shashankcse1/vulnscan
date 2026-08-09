package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 634 (E6785–E6795). */
@Component
public class EnhancementBatchPhase634Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase634Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(634, 6785, 6795, 1191,
                List.of("E6785", "E6786", "E6787", "E6788", "E6789", "E6790", "E6791", "E6792", "E6793", "E6794", "E6795"));
    }
}
