# API 계약 초안

모든 보호 API는 Supabase JWT를 검증하고, URL 발급 직전에 소유자 또는 `file_permissions` 권한을 확인한다.

| 메서드·경로 | 용도 | 권한 |
| --- | --- | --- |
| `POST /v1/keyring` | 공개키·암호화 개인키 번들 등록 또는 교체 | 본인 |
| `GET /v1/keyring/me` | 잠긴 개인키 번들 조회 | 본인 |
| `POST /v1/uploads` | 업로드 세션·PUT URL 생성 | 로그인 사용자 |
| `POST /v1/uploads/{id}/complete` | 매니페스트·서명·소유자 FEK 저장 | 소유자 |
| `GET /v1/files` | 소유·공유 파일 목록 | 권한 사용자 |
| `GET /v1/files/{id}/download` | 매니페스트·수신자 FEK·GET URL 발급 | 권한 사용자 |
| `POST /v1/files/{id}/permissions` | 수신자별 `encrypted_fek` 저장 | 소유자 |
| `DELETE /v1/files/{id}/permissions/{user_id}` | 향후 다운로드 권한 회수 | 소유자 |

구체적인 JSON 스키마 변경은 구현 PR보다 먼저 이 문서와 `packages/contracts/`에 반영한다.

## 제안: 파일별로 확인한 공개키 지문 기억

- 실제 권한이 활성화된 파일에 한해, 송신자는 해당 수신자의 암호화 공개키 지문을, 수신자는 파일 서명자의 공개키 지문을 본인 계정에 저장한다. 최초 확인은 현재처럼 독립 경로에서 수행한다.
- 각 확인 기록은 계정 ID, 파일 ID, 권한 ID, 권한 부여 시각, 상대 ID, 용도, 지문, 본인 서명 키 버전과 포맷 버전을 포함하고, 본인의 RSA-PSS 개인키로 정규화 바이트에 서명한다. 서버에 서명 개인키나 파일 보호 암호를 보내지 않는다.
- 다른 기기는 잠금 해제한 본인 개인키에 대응하는 공개키로 서명을 검증하고, 활성 권한과 권한 부여 시각을 대조한 뒤에만 입력값을 복원한다. 서명 실패나 키·권한 변경 시 수동 재확인을 요구한다. 서명은 서버의 삭제·롤백이나 악성 웹 코드 배포까지 막는다는 의미가 아니다.
- 기록은 `file_permissions`의 개별 부여에 연결된다. 권한 회수 시 양측의 해당 파일 확인 기록을 삭제하며, 다시 공유하면 양측이 별도로 다시 확인한다. 다른 파일·다른 수신자의 기록은 영향을 받지 않는다.
- 기존 공유에는 확인 기록이 없으므로 현재와 같이 최초 입력이 필요하다. 저장 실패가 파일 공유·다운로드 자체의 성공 여부를 거짓으로 표시하게 해서는 안 된다.

## 키링 등록 요청 최소 필드

```json
{
  "encryptionPublicKeyJwk": {},
  "signingPublicKeyJwk": {},
  "encryptedPrivateKeyBundle": {
    "formatVersion": 1,
    "kdf": { "algorithm": "PBKDF2", "hash": "SHA-256", "iterations": 600000, "salt": "base64" },
    "iv": "base64",
    "ciphertext": "base64"
  },
  "keyVersion": "v1"
}
```

인증된 사용자의 ID는 JWT에서 얻으며 요청 본문으로 받지 않는다.

## 제안: v2 파일 업로드·다운로드 연동

### 제안: MVP 파일 크기 제한

- 브라우저 다운로드가 검증 전후 파일 전체를 메모리에 보관하므로, MVP의 파일 평문 크기 상한은 **64 MiB (67,108,864바이트)**로 제안한다. 빈 파일과 정확히 상한인 파일은 허용하며, 초과 파일은 거부한다. 이는 운영 제한이며 v2 암호 포맷이나 청크 크기를 바꾸지 않는다. 기기 메모리 상황에 따라 상한 이내 파일도 실패할 수 있다.
- 인증된 클라이언트가 Supabase Data API의 `create_upload` RPC를 직접 호출할 수도 있으므로, 같은 상한과 최대 8개 청크를 데이터베이스 함수에서도 강제한다. API만을 우회한 요청도 데이터베이스에서 거부한다.
- 업로드 클라이언트는 세션 생성 전에 검사하고, API는 업로드 요청을 검증한다. 다운로드 클라이언트는 신뢰할 수 없는 매니페스트의 `plainSize`를 정수·범위 검증한 뒤 청크를 가져오기 전에 같은 상한을 검사한다. 초과 시 원문 결과를 생성하지 않는다. 이미 저장된 상한 초과 파일도 이 MVP 클라이언트에서는 다운로드하지 않는다.
- 이 제한은 공용 계약 PR 검토 후 업로드·다운로드 구현과 테스트에 적용한다. 대용량 지원은 별도의 스트리밍 설계가 필요하다.

아래는 구현 전 팀 리뷰를 위한 계약 초안이다. 기존 `/v1/`은 HTTP API 경로 버전이며 파일의 `formatVersion: 2`와 서로 다른 개념이다. 서버와 양쪽 클라이언트가 v2를 함께 구현하기 전까지 이 초안은 동작을 보장하지 않는다. 지원하지 않는 파일 포맷은 명시적으로 거절하고 다른 버전으로 재해석하지 않는다.

- `POST /v1/uploads`: `{plainSize, chunkSize, chunkCount}`에서 `chunkCount = max(1, ceil(plainSize / chunkSize))`를 검증한다. 0바이트도 청크 1개와 PUT URL 1개가 필요하다. 서버 유효성 검사와 DB `create_upload`를 함께 변경해야 한다.
- `POST /v1/uploads/{uploadId}/complete`: `{manifest, manifestBytes, signature, encryptedFek, recipientKeyVersion, metadataEnvelope}`를 제안한다. `manifest`는 `FileManifestV2`, `metadataEnvelope`는 `{iv, ciphertext}`다. `manifestBytes`는 JCS 매니페스트 UTF-8 바이트를 Base64로 인코딩한 값이다. `encryptedFek`는 소유자 OAEP 공개키로 포장한 384바이트 FEK다.
- 서버는 본인 권한, 매니페스트의 JCS 바이트와 Base64 디코딩한 `manifestBytes`의 일치, `metadataSha256`, 서명과 암호문 객체의 크기·해시를 확인한다. 서버는 FEK를 알지 못하므로 GCM 태그는 검증하지 못한다.
- `GET /v1/files/{fileId}/download`: 검증에 필요한 `manifest`, `manifestBytes`, `signature`, `metadataEnvelope`, 수신자 `encryptedFek`, `recipientKeyVersion`, 송신자 ID·키 버전 및 청크 URL을 전달한다. 응답에 공개키가 있더라도 수신자는 독립적으로 신뢰를 확인해야 한다.
- 공유 API의 `encryptedFek`는 **수신자별** OAEP 공개키로 포장한다. 기존 권한 회수는 향후 URL 발급을 차단하는 기능이며 이미 전달된 키나 내려받은 파일의 회수를 의미하지 않는다.
- 프로토타입은 기존 Supabase RPC `get_recipient_public_key(p_user_id)`로 수신자의 공개 암호화 키·버전을 조회한다. 발신자는 별도 경로로 받은 수신자 암호화 키 지문과 대조한 뒤에만 FEK를 포장한다. 수신자는 다운로드 응답의 송신자 ID·공개 서명 키 지문을 별도 경로로 확인한 값과 대조한다. 지문은 RSA 공개 JWK의 `{e,kty,n}`에 대한 `Base64(SHA-256(UTF8(JCS(...))))`이다. 서버가 전달한 지문을 그대로 신뢰하지 않는다.
- 브라우저는 설정된 HTTPS 저장소 origin에 속한 서명 URL만 사용하며, URL 쿼리를 기록하지 않는다. 파일명은 메타데이터 검증 후 다운로드 이름으로만 사용하고 경로 구분자는 제거한다.
