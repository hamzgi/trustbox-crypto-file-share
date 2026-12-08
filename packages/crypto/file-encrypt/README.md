# File encryption (A / 박지민)

현재 단계: A/C 대화 합의에 따른 독립 암호 모듈 프로토타입.
공용 계약 발행, Worker, 업로드 API 및 화면 연결은 아직 완료되지 않았다.

## 실행

저장소 루트에서 Node 24 기준:

```powershell
node --experimental-strip-types --test tests/upload/file-encrypt.test.mjs
```

## 사용과 수명

`encryptFile({ file, fileId, signingKeyId, signingKey, wrapFek, onChunk, signal, onProgress })`

- 호출마다 새 FEK를 생성한다. `wrapFek`는 Worker 내부에서 B의 래핑 모듈을 호출하기 위한 주입 지점이다. 현재 실제 B 연동은 없다.
- `onChunk`를 순차적으로 await하므로 동시에 파일 전체 암호문을 메모리에 보관할 필요가 없다. PUT 재시도는 이 콜백 안에서 동일한 bytes를 재전송한다.
- 취소나 실패 후 재호출은 새 FEK로 전체 암호화를 시작한다. 부분 업로드 정리는 호출자의 책임이다.
- IV는 FEK마다 난수 8바이트 prefix와 big-endian 4바이트 청크 인덱스로 구성한다. 동일 호출 내 중복이 불가능하다. 이 FEK로 메타데이터를 암호화하면 안 된다.
- 결과는 manifest, signature, encryptedFek만 포함한다. 키나 원문을 로그에 남기지 않는다.
- 파일 ID는 암호화 시작 전에 확정해야 한다. AAD와 서명에 포함되므로 중간 변경할 수 없다.
- 진행률은 onChunk 성공 기준이며, 마지막 청크 완료 후에도 서명 완료 전에는 최종 성공이 아니다.

## C / PM 전달 항목

PM 소유 `docs/crypto-contract.md` 및 `packages/contracts/` 반영을 위한 안이다.
공용 계약을 임의로 변경하지 않았으며 병합 전 C + PM 리뷰가 필요하다.

1. AES-GCM 출력은 ciphertext || 16바이트 tag. SHA-256은 이 전체 객체에 적용.
2. 표준 Base64, 필요한 패딩 포함.
3. 매니페스트는 RFC 8785 JCS, UTF-8, BOM/끝 개행 없음.
4. PSS에는 SHA256(canonical 매니페스트)의 raw 32바이트 digest 전달. SHA-256 키, saltLength 32. 내부 추가 해싱 포함.
5. 빈 파일도 평문 길이 0인 청크 1개. 저장 객체는 태그 16바이트.
6. AAD는 UTF8(JCS(["trustbox:file-chunk",1,fileId,index,plainLength])).
7. 메타데이터는 현재 FEK 범위에서 제외. B의 wrapped FEK 인코딩은 별도 계약 대상.

현재 canonical 함수는 이 모듈의 JSON 데이터 범위만 지원한다. 공용 구현이 정해지면 벡터를 유지하면서 교체한다.
테스트는 Node Web Crypto로 검증한 것이며 C 모듈과 실제 브라우저 교차 테스트는 별도로 필요하다.
