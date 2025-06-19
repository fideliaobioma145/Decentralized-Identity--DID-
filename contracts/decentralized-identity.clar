(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u100))
(define-constant ERR_IDENTITY_NOT_FOUND (err u101))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u102))
(define-constant ERR_INVALID_ISSUER (err u103))
(define-constant ERR_CREDENTIAL_EXPIRED (err u104))
(define-constant ERR_CREDENTIAL_REVOKED (err u105))
(define-constant ERR_ALREADY_EXISTS (err u106))

(define-map identities
  { did: principal }
  {
    public-key: (string-ascii 64),
    created-at: uint,
    updated-at: uint,
    is-active: bool
  }
)

(define-map credentials
  { credential-id: (string-ascii 64) }
  {
    holder: principal,
    issuer: principal,
    credential-type: (string-ascii 32),
    data-hash: (string-ascii 64),
    issued-at: uint,
    expires-at: uint,
    is-revoked: bool
  }
)

(define-map trusted-issuers
  { issuer: principal }
  {
    name: (string-ascii 64),
    added-at: uint,
    is-active: bool
  }
)

(define-map holder-credentials
  { holder: principal, credential-id: (string-ascii 64) }
  { exists: bool }
)

(define-map issuer-credentials
  { issuer: principal, credential-id: (string-ascii 64) }
  { exists: bool }
)

(define-data-var next-credential-nonce uint u0)

(define-public (create-identity (public-key (string-ascii 64)))
  (let ((caller tx-sender))
    (asserts! (is-none (map-get? identities { did: caller })) ERR_ALREADY_EXISTS)
    (map-set identities
      { did: caller }
      {
        public-key: public-key,
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        is-active: true
      }
    )
    (ok caller)
  )
)

(define-public (update-identity (public-key (string-ascii 64)))
  (let ((caller tx-sender))
    (match (map-get? identities { did: caller })
      identity-data
      (begin
        (map-set identities
          { did: caller }
          (merge identity-data {
            public-key: public-key,
            updated-at: stacks-block-height
          })
        )
        (ok true)
      )
      ERR_IDENTITY_NOT_FOUND
    )
  )
)

(define-public (deactivate-identity)
  (let ((caller tx-sender))
    (match (map-get? identities { did: caller })
      identity-data
      (begin
        (map-set identities
          { did: caller }
          (merge identity-data {
            is-active: false,
            updated-at: stacks-block-height
          })
        )
        (ok true)
      )
      ERR_IDENTITY_NOT_FOUND
    )
  )
)

(define-public (add-trusted-issuer (issuer principal) (name (string-ascii 64)))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (map-set trusted-issuers
      { issuer: issuer }
      {
        name: name,
        added-at: stacks-block-height,
        is-active: true
      }
    )
    (ok true)
  )
)

(define-public (remove-trusted-issuer (issuer principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (match (map-get? trusted-issuers { issuer: issuer })
      issuer-data
      (begin
        (map-set trusted-issuers
          { issuer: issuer }
          (merge issuer-data { is-active: false })
        )
        (ok true)
      )
      ERR_INVALID_ISSUER
    )
  )
)

(define-public (issue-credential 
  (holder principal)
  (credential-type (string-ascii 32))
  (data-hash (string-ascii 64))
  (expires-at uint)
)
  (let (
    (issuer tx-sender)
    (credential-id (generate-credential-id))
  )
    (asserts! (is-trusted-issuer issuer) ERR_INVALID_ISSUER)
    (asserts! (is-some (map-get? identities { did: holder })) ERR_IDENTITY_NOT_FOUND)
    (asserts! (> expires-at stacks-block-height) ERR_CREDENTIAL_EXPIRED)
    
    (map-set credentials
      { credential-id: credential-id }
      {
        holder: holder,
        issuer: issuer,
        credential-type: credential-type,
        data-hash: data-hash,
        issued-at: stacks-block-height,
        expires-at: expires-at,
        is-revoked: false
      }
    )
    
    (map-set holder-credentials
      { holder: holder, credential-id: credential-id }
      { exists: true }
    )
    
    (map-set issuer-credentials
      { issuer: issuer, credential-id: credential-id }
      { exists: true }
    )
    
    (ok credential-id)
  )
)

(define-public (revoke-credential (credential-id (string-ascii 64)))
  (let ((issuer tx-sender))
    (match (map-get? credentials { credential-id: credential-id })
      credential-data
      (begin
        (asserts! (is-eq (get issuer credential-data) issuer) ERR_NOT_AUTHORIZED)
        (map-set credentials
          { credential-id: credential-id }
          (merge credential-data { is-revoked: true })
        )
        (ok true)
      )
      ERR_CREDENTIAL_NOT_FOUND
    )
  )
)

(define-read-only (get-identity (did principal))
  (map-get? identities { did: did })
)

(define-read-only (get-credential (credential-id (string-ascii 64)))
  (map-get? credentials { credential-id: credential-id })
)

(define-read-only (is-trusted-issuer (issuer principal))
  (match (map-get? trusted-issuers { issuer: issuer })
    issuer-data (get is-active issuer-data)
    false
  )
)

(define-read-only (verify-credential (credential-id (string-ascii 64)))
  (match (map-get? credentials { credential-id: credential-id })
    credential-data
    (and
      (not (get is-revoked credential-data))
      (> (get expires-at credential-data) stacks-block-height)
      (is-trusted-issuer (get issuer credential-data))
    )
    false
  )
)

(define-read-only (get-trusted-issuer (issuer principal))
  (map-get? trusted-issuers { issuer: issuer })
)

(define-read-only (has-credential (holder principal) (credential-id (string-ascii 64)))
  (is-some (map-get? holder-credentials { holder: holder, credential-id: credential-id }))
)

(define-private (generate-credential-id)
  (let ((nonce (var-get next-credential-nonce)))
    (var-set next-credential-nonce (+ nonce u1))
    (int-to-ascii (+ (* stacks-block-height u1000000) nonce))
  )
)