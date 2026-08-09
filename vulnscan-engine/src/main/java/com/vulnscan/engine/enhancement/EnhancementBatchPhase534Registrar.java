package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 534 (E5685–E5695). */
@Component
public class EnhancementBatchPhase534Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase534Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(534, 5685, 5695, 1091,
                List.of("E5685", "E5686", "E5687", "E5688", "E5689", "E5690", "E5691", "E5692", "E5693", "E5694", "E5695"));
    }
}
