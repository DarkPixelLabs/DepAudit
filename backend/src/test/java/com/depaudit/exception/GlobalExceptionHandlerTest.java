package com.depaudit.exception;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.context.annotation.Import;

@WebMvcTest(controllers = GlobalExceptionHandlerTest.TestController.class)
@Import(GlobalExceptionHandler.class)
class GlobalExceptionHandlerTest {
    @Autowired MockMvc mvc;

    @RestController
    public static class TestController {
        @PostMapping("/test/large") void large() { throw new MaxUploadSizeExceededException(1024); }
        @PostMapping("/test/part") void part(@RequestPart("file") MultipartFile file) {}
        @PostMapping("/test/json") void json(@RequestBody Payload payload) {}
        @GetMapping("/test/{id}") String id(@PathVariable Long id) { return id.toString(); }
    }
    record Payload(String value) {}

    @Test void mapsMaxUploadSizeTo413() throws Exception {
        mvc.perform(post("/test/large")).andExpect(status().isPayloadTooLarge())
                .andExpect(jsonPath("$.code").value("FILE_TOO_LARGE"));
    }

    @Test void mapsMissingMultipartPartTo400() throws Exception {
        mvc.perform(multipart("/test/part")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test void mapsMalformedJsonTo400() throws Exception {
        mvc.perform(post("/test/json").contentType(MediaType.APPLICATION_JSON).content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }

    @Test void mapsPathTypeMismatchTo400() throws Exception {
        mvc.perform(get("/test/not-a-number")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_REQUEST"));
    }
}