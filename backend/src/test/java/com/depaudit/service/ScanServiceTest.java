package com.depaudit.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import com.depaudit.entity.Scan;
import com.depaudit.repository.ScanRepository;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestClient;

class ScanServiceTest {
    @Test void mapsRealisticLog4ShellRecordIntoPersistedFinding() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        var fixture = mapper.readTree(getClass().getResourceAsStream("/osv-log4shell.json"));
        OsvClientService osv = mock(OsvClientService.class);
        when(osv.queryBatch(any())).thenReturn(List.of(mapper.createObjectNode()
                .set("vulns", mapper.createArrayNode().add(fixture))));
        ScanRepository repository = mock(ScanRepository.class);
        when(repository.save(any(Scan.class))).thenAnswer(invocation -> invocation.getArgument(0));
        var service = new ScanService(new PomParserService(), osv, repository,
                new SeverityMapper(), RestClient.create());
        String pom = "<project><artifactId>log4shell-demo</artifactId><dependencies>"
                + "<dependency><groupId>org.apache.logging.log4j</groupId>"
                + "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>"
                + "</dependencies></project>";
        var result = service.scanUpload(pom.getBytes(StandardCharsets.UTF_8), "pom.xml");
        var finding = result.dependencies().get(0).vulnerabilities().get(0);
        assertEquals("CVE-2021-44228", finding.cveId());
        assertEquals("CRITICAL", finding.severity());
        assertEquals(10.0, finding.cvssScore());
        assertEquals("2.15.0", finding.fixedVersion());
        assertEquals("https://nvd.nist.gov/vuln/detail/CVE-2021-44228", finding.referenceUrl());
        verify(repository).save(any(Scan.class));
    }

    @Test void rejectsNonPomFile() {
        var service = new ScanService(new PomParserService(), mock(OsvClientService.class),
                mock(ScanRepository.class), new SeverityMapper(), RestClient.create());
        assertThrows(IllegalArgumentException.class,
                () -> service.scanUpload(new byte[0], "build.xml"));
    }
}