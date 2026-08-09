package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 564 (E6015–E6025). */
@Component
public class EnhancementBatchPhase564Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase564Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(564, 6015, 6025, 1121,
                List.of("E6015", "E6016", "E6017", "E6018", "E6019", "E6020", "E6021", "E6022", "E6023", "E6024", "E6025"));
    }
}
