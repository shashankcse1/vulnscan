package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 122 (E1188–E1198). */
@Component
public class EnhancementBatchPhase122Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase122Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(122, 1188, 1198, 653,
                List.of("E1188", "E1189", "E1190", "E1191", "E1192", "E1193", "E1194", "E1195", "E1196", "E1197", "E1198"));
    }
}
