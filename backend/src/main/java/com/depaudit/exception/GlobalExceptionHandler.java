package com.depaudit.exception;

import com.depaudit.dto.ScanDtos.ApiError;
import com.depaudit.service.OsvClientService;
import java.util.NoSuchElementException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.*;
import org.springframework.web.multipart.support.MissingServletRequestPartException;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.multipart.MaxUploadSizeExceededException;

@RestControllerAdvice
public class GlobalExceptionHandler {
    private static final Logger log = LoggerFactory.getLogger(GlobalExceptionHandler.class);

    @ExceptionHandler(IllegalArgumentException.class)
    ResponseEntity<ApiError> bad(IllegalArgumentException e) {
        return ResponseEntity.badRequest().body(new ApiError("INVALID_REQUEST", e.getMessage()));
    }
    @ExceptionHandler(NoSuchElementException.class)
    ResponseEntity<ApiError> missing(NoSuchElementException e) {
        return ResponseEntity.status(404).body(new ApiError("NOT_FOUND", e.getMessage()));
    }
    @ExceptionHandler(OsvClientService.OsvUnavailableException.class)
    ResponseEntity<ApiError> osv() {
        return ResponseEntity.status(502).body(new ApiError("OSV_UNAVAILABLE", "OSV.dev is temporarily unavailable"));
    }
    @ExceptionHandler(MaxUploadSizeExceededException.class)
    ResponseEntity<ApiError> tooLarge(MaxUploadSizeExceededException e) {
        return ResponseEntity.status(413).body(new ApiError("FILE_TOO_LARGE", "Uploaded file exceeds the allowed size"));
    }
    @ExceptionHandler({MissingServletRequestPartException.class, HttpMessageNotReadableException.class})
    ResponseEntity<ApiError> invalidRequest(Exception e) {
        return ResponseEntity.badRequest().body(new ApiError("INVALID_REQUEST", "Request is missing required data or is malformed"));
    }
    @ExceptionHandler(MethodArgumentTypeMismatchException.class)
    ResponseEntity<ApiError> typeMismatch(MethodArgumentTypeMismatchException e) {
        return ResponseEntity.badRequest().body(new ApiError("INVALID_REQUEST", "Invalid value for request parameter: " + e.getName()));
    }
    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiError> other(Exception e) {
        log.error("Unhandled request exception", e);
        return ResponseEntity.status(500).body(new ApiError("INTERNAL_ERROR", "An unexpected error occurred"));
    }
}