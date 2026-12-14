package com.depaudit.service;

import com.depaudit.entity.Vulnerability.Severity;
import org.springframework.stereotype.Component;

@Component
public class SeverityMapper {
    public Severity fromScore(Double score) {
        if (score == null) return Severity.UNKNOWN;
        if (score >= 9.0) return Severity.CRITICAL;
        if (score >= 7.0) return Severity.HIGH;
        if (score >= 4.0) return Severity.MEDIUM;
        if (score > 0.0) return Severity.LOW;
        return Severity.UNKNOWN;
    }

    public Severity fromOsv(String value) {
        if (value == null) return Severity.UNKNOWN;
        return switch (value.toUpperCase()) {
            case "CRITICAL" -> Severity.CRITICAL;
            case "HIGH", "SEVERE" -> Severity.HIGH;
            case "MEDIUM", "MODERATE" -> Severity.MEDIUM;
            case "LOW" -> Severity.LOW;
            default -> Severity.UNKNOWN;
        };
    }

    /** Calculates the CVSS v3.0/v3.1 base score from a vector string. */
    public Double scoreFromVector(String vector) {
        if (vector == null || !(vector.startsWith("CVSS:3.0/") || vector.startsWith("CVSS:3.1/"))) return null;
        try {
            double av = metric(vector, "AV", "N", .85, "A", .62, "L", .55, "P", .2);
            double ac = metric(vector, "AC", "L", .77, "H", .44);
            double pr;
            String prValue = value(vector, "PR");
            boolean scopeChanged = "C".equals(value(vector, "S"));
            pr = switch (prValue) {
                case "N" -> .85;
                case "L" -> scopeChanged ? .68 : .62;
                case "H" -> scopeChanged ? .5 : .27;
                default -> throw new IllegalArgumentException("Invalid PR");
            };
            double ui = metric(vector, "UI", "N", .85, "R", .62);
            double c = metric(vector, "C", "H", .56, "L", .22, "N", 0);
            double i = metric(vector, "I", "H", .56, "L", .22, "N", 0);
            double a = metric(vector, "A", "H", .56, "L", .22, "N", 0);
            double impact;
            if (!scopeChanged) {
                double isc = 1 - (1-c)*(1-i)*(1-a);
                impact = 6.42 * isc;
            } else {
                double isc = 1 - (1-c)*(1-i)*(1-a);
                impact = 7.52*(isc-.029)-3.25*Math.pow(isc-.02,15);
            }
            if (impact <= 0) return 0.0;
            double exploitability = 8.22 * av * ac * pr * ui;
            double base = scopeChanged
                    ? Math.min(1.08*(impact+exploitability)-1.08, 10)
                    : Math.min(impact+exploitability, 10);
            return Math.ceil(base * 10.0) / 10.0;
        } catch (RuntimeException ex) {
            return null;
        }
    }

    private String value(String vector, String key) {
        for (String part : vector.substring(vector.indexOf('/') + 1).split("/")) {
            String[] pair = part.split("=", 2);
            if (pair.length == 2 && pair[0].equals(key)) return pair[1];
        }
        throw new IllegalArgumentException("Missing " + key);
    }

    private double metric(String vector, String key, Object... choices) {
        String actual = value(vector, key);
        for (int i=0; i<choices.length; i+=2) if (choices[i].equals(actual)) return (double) choices[i+1];
        throw new IllegalArgumentException("Invalid " + key);
    }
}