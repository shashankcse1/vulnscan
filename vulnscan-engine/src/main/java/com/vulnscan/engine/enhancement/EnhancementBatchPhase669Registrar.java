package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 669 (E7170–E7180). */
@Component
public class EnhancementBatchPhase669Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase669Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(669, 7170, 7180, 1226,
                List.of("E7170", "E7171", "E7172", "E7173", "E7174", "E7175", "E7176", "E7177", "E7178", "E7179", "E7180"));
    }
}
