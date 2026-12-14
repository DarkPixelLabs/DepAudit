package com.depaudit.exception;

import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

@RestController
public class ExceptionTestController {
    record Payload(String value) {}
    @PostMapping("/test/large") public void large() { throw new MaxUploadSizeExceededException(1024); }
    @PostMapping("/test/part") public void part(@RequestPart("file") MultipartFile file) {}
    @PostMapping("/test/json") public void json(@RequestBody Payload payload) {}
    @GetMapping("/test/{id}") public String id(@PathVariable Long id) { return id.toString(); }
}