package com.depaudit.service;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;
import com.depaudit.entity.Vulnerability.Severity;

class SeverityMapperTest {
    private final SeverityMapper mapper = new SeverityMapper();

    @Test void mapsCvssScores() {
        assertEquals(Severity.CRITICAL, mapper.fromScore(9.0));
        assertEquals(Severity.HIGH, mapper.fromScore(7.0));
        assertEquals(Severity.MEDIUM, mapper.fromScore(4.0));
        assertEquals(Severity.LOW, mapper.fromScore(2.0));
        assertEquals(Severity.UNKNOWN, mapper.fromScore(null));
    }

    @Test void calculatesCvssV31BaseScores() {
        assertEquals(9.8, mapper.scoreFromVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"));
        assertEquals(10.0, mapper.scoreFromVector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"));
        assertEquals(Severity.CRITICAL, mapper.fromScore(mapper.scoreFromVector(
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")));
    }

    @Test void rejectsUnsupportedOrMalformedVectors() {
        assertNull(mapper.scoreFromVector("CVSS:4.0/AV:N"));
        assertNull(mapper.scoreFromVector("not-a-vector"));
    }
}