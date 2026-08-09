package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 398 (E4189–E4199). */
@Component
public class EnhancementBatchPhase398Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase398Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(398, 4189, 4199, 955,
                List.of("E4189", "E4190", "E4191", "E4192", "E4193", "E4194", "E4195", "E4196", "E4197", "E4198", "E4199"));
    }
}
