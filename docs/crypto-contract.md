# 암호 포맷 계약

## 키 용도

- 사용자당 RSA-OAEP 3072비트 키쌍 1개: FEK 래핑·복원 전용
- 사용자당 RSA-PSS 3072비트 키쌍 1개: 매니페스트 서명·검증 전용
- 파일당 무작위 256비트 FEK 1개: v1에서는 파일 청크 암호화 키, 아래 v2에서는 키 파생 입력으로 사용

## 개인키 번들

가입 직후 브라우저는 각 개인키를 PKCS#8로 내보내 하나의 JSON payload로 묶는다. 이 payload는 PBKDF2-HMAC-SHA-256(초기 600,000회, salt 16바이트)으로 파생한 AES-256-GCM KEK로만 암호화한다.

```json
{
  "formatVersion": 1,
  "kdf": {
    "algorithm": "PBKDF2",
    "hash": "SHA-256",
    "iterations": 600000,
    "salt": "base64"
  },
  "iv": "base64-12-byte-iv",
  "ciphertext": "base64-ciphertext-and-gcm-tag"
}
```

API와 DB는 이 객체를 불투명한 암호문으로 취급하며 개인키·비밀번호·KEK를 복호화하거나 로그에 남기지 않는다.

## 기존 v1 파일 매니페스트

```json
{
  "formatVersion": 1,
  "fileId": "uuid",
  "chunkSize": 8388608,
  "plainSize": 1,
  "chunkCount": 1,
  "chunks": [{ "index": 0, "iv": "base64", "cipherSha256": "base64" }],
  "signingKeyId": "key-version"
}
```

- 각 청크의 IV는 12바이트이며 같은 FEK에서 재사용할 수 없다.
- 기존 구현은 매니페스트를 canonical UTF-8로 인코딩하여 SHA-256을 계산한 뒤, 그 digest를 RSA-PSS(SHA-256, saltLength 32)의 입력으로 전달한다. PSS 내부에서도 해시하므로 v2와 서명 입력이 다르다.
- AES-GCM 인증 태그 실패, SHA-256 불일치, RSA-PSS 검증 실패 시 즉시 중단한다.

## 제안: v2 파일 암호 포맷

> 계약 검토 초안이다. v2를 지원한다고 표시된 엔드포인트나 클라이언트가 이미 구현됐다는 뜻은 아니다. 기존 v1 파일을 묵시적으로 v2로 해석하거나 실패 시 다른 버전으로 재시도하지 않는다. 지원하지 않는 버전은 거절한다. 개인키 번들의 `formatVersion: 1`은 별개의 버전으로 유지한다.

MVP 통합 경로는 파일 포맷 v2만 처리한다. 기존 v1 파일의 보존 여부는 확인되지 않았으므로 호환성을 주장하거나 기존 v1 코드를 삭제하지 않는다. v1 파일 지원이 필요하면 별도 명시적 검증 경로와 이행 계획을 마련한다.

### 키, 인코딩, 입력

- 파일마다 CSPRNG로 새 32바이트 FEK를 생성한다. 수신자별 RSA-OAEP-3072/SHA-256 공개키로 FEK를 암호화하면 384바이트 `encryptedFek`가 된다. FEK, 파생 키 및 개인키 평문은 서버나 로그로 보내지 않는다.
- `fileId`는 소문자 하이픈 UUID 문자열이다. HKDF-SHA-256의 IKM은 FEK, salt는 `UTF8(fileId)`다. info가 각각 `UTF8("trustbox:v2:chunk-aes-gcm")`, `UTF8("trustbox:v2:metadata-aes-gcm")`인 32바이트 출력을 `chunkKey`, `metadataKey`로 사용한다. 두 키는 AES-256-GCM 전용이며 서로 재사용하지 않는다.
- JSON을 바이트로 바꿀 때 RFC 8785 JCS 결과를 줄바꿈 없이 UTF-8로 인코딩한다. 이진 필드는 표준 Base64(`+`, `/`, `=` 패딩)를 사용한다. SHA-256 필드는 32바이트 digest를 Base64로 표현한다.
- 파일 청크 크기는 8 MiB, 최대 청크 수는 10,000개다. `chunkCount = max(1, ceil(plainSize / chunkSize))`이며 청크 인덱스는 0부터 연속한다. 빈 파일도 인덱스 0의 평문 길이 0인 청크 하나와 16바이트 인증 태그 객체를 만든다.

### 청크와 메타데이터

- 청크별 IV는 파일마다 CSPRNG로 생성한 8바이트 prefix에 청크 인덱스의 부호 없는 4바이트 big-endian 값을 연결한 12바이트다. 인덱스는 `0 <= index < 2^32`다. 각 파일의 FEK는 새로 만들어 같은 키의 IV 재사용을 막는다.
- 청크 AAD는 `JCS(["trustbox:file-chunk", 2, fileId, index, plainLength])`의 UTF-8 바이트다. `plainLength`는 해당 청크의 평문 바이트 수다. 암호문 객체는 AES-GCM 암호문 뒤에 16바이트 태그를 붙인 바이트열이며 `cipherSha256`은 그 전체의 SHA-256이다.
- 메타데이터는 별도 `metadataKey`, CSPRNG로 생성한 12바이트 IV 및 `JCS(["trustbox:file-metadata", 2, fileId])`의 UTF-8 AAD로 AES-GCM 암호화한다. 평문은 `{"filename": "원본 파일명"}` 객체의 JCS UTF-8 바이트이며 최대 65,536바이트다. 봉투는 정확히 `{ "iv": "...", "ciphertext": "..." }`이며 `ciphertext`는 암호문과 뒤따르는 16바이트 태그를 Base64로 표현한다. 클라이언트는 복호화된 파일명을 저장 경로로 해석하지 않는다.
- `metadataSha256`은 `UTF8(JCS(metadataEnvelope))`의 SHA-256 digest를 Base64로 인코딩한 값이다. 메타데이터 원문이나 원본 파일 해시를 공개하지 않는다.

### 매니페스트와 서명

v2는 기존 매니페스트 필드와 `metadataSha256`을 포함한다. 아래 값은 형식 설명용 자리표시자이며 실행 가능한 테스트 벡터가 아니다.

```json
{
  "formatVersion": 2,
  "fileId": "00000000-0000-4000-8000-000000000001",
  "chunkSize": 8388608,
  "plainSize": 0,
  "chunkCount": 1,
  "chunks": [{ "index": 0, "iv": "base64", "cipherSha256": "base64" }],
  "signingKeyId": "key-version",
  "metadataSha256": "base64"
}
```

- `manifestBytes = UTF8(JCS(manifest))`이다. RSA-PSS(SHA-256, saltLength 32) 서명 API에 이 바이트 **원문을 직접** 전달한다. SHA-256으로 미리 해시하여 전달하지 않는다. API의 `manifestBytes`, `signature`는 각각 바이트를 Base64로 인코딩한 값이다.
- 수신자는 신뢰할 수 있는 송신자 공개키로 서명을 확인하고, 매니페스트와 `manifestBytes`의 일치, 메타데이터 봉투 해시, 각 청크의 SHA-256, GCM 태그 및 청크 수·크기를 검증한다. 모두 성공한 뒤에만 복원 파일을 사용자에게 제공한다. GCM 또는 서명 실패 시 중단한다.
- 서버는 불투명한 암호문을 저장하며 GCM 태그를 복호화 검증하지 못한다. 서명 검증이 신원 확인이 되려면 아래의 송신자 공개키 신뢰 전제가 별도로 충족되어야 한다.

## 송신자 공개키 신뢰 전제 (프로토타입)

수신자는 파일 패키지와 독립적으로 확인한 송신자 ID, 키 버전 및 RSA-PSS 공개키를 검증기에 전달한다. `signingKeyId`는 사용자별 버전이므로 단독으로 송신자를 식별하지 않는다. 검증기는 전달된 키가 서명과 일치하는지만 확인하며, 사용자 ID와 공개키의 최초 연결이나 키 변경의 신뢰성을 스스로 보장하지 않는다. 실제 연동 전 별도 경로의 지문 대조 또는 인증서 기반 확인, 키 변경 검증 및 안전한 신뢰 저장소가 필요하다. 서버 또는 다운로드 응답에서 받은 키를 확인 없이 신뢰하면 안 된다.
