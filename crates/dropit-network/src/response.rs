// This file has been modified by DropIT contributors.
// It includes code derived from LocalSend (https://github.com/localsend/localsend),
// commit c9c3e3fc01fbf96a835838b067a30f51787344bc, file `packages/core/src/http/server/common/response.rs`.
// Original copyright: Copyright 2022-2026 Tien Nam Do.
// Licensed under the Apache License, Version 2.0.

use bytes::Bytes;
use dropit_protocol::ErrorResponse;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::{header, Response, StatusCode};
use serde::Serialize;

pub type BoxedBody = BoxBody<Bytes, std::io::Error>;

pub fn full_body(bytes: impl Into<Bytes>) -> BoxedBody {
    Full::new(bytes.into())
        .map_err(std::io::Error::other)
        .boxed()
}

pub fn empty_body() -> BoxedBody {
    full_body(Bytes::new())
}

pub fn json_response<T: Serialize>(status: StatusCode, body: &T) -> Response<BoxedBody> {
    let mut response = Response::new(full_body(
        serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec()),
    ));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("application/json"),
    );
    response
}

pub fn error_response(status: StatusCode, message: impl Into<String>) -> Response<BoxedBody> {
    json_response(
        status,
        &ErrorResponse {
            message: message.into(),
        },
    )
}
