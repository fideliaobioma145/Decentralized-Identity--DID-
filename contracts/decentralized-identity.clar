(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u100))
(define-constant ERR_IDENTITY_NOT_FOUND (err u101))
(define-constant ERR_CREDENTIAL_NOT_FOUND (err u102))
(define-constant ERR_INVALID_ISSUER (err u103))
(define-constant ERR_CREDENTIAL_EXPIRED (err u104))
(define-constant ERR_CREDENTIAL_REVOKED (err u105))
(define-constant ERR_ALREADY_EXISTS (err u106))
(define-constant ERR_INSUFFICIENT_GUARDIANS (err u107))
(define-constant ERR_RECOVERY_NOT_ACTIVE (err u108))
(define-constant ERR_RECOVERY_ALREADY_CONFIRMED (err u109))
(define-constant ERR_GUARDIAN_ALREADY_EXISTS (err u110))
(define-constant ERR_GUARDIAN_NOT_FOUND (err u111))
(define-constant ERR_INVALID_RECOVERY_THRESHOLD (err u112))
(define-constant ERR_BATCH_EMPTY (err u113))
(define-constant ERR_BATCH_TOO_LARGE (err u114))
(define-constant ERR_BATCH_PARTIAL_FAILURE (err u115))
(define-constant ERR_SCHEMA_NOT_FOUND (err u116))
(define-constant ERR_SCHEMA_ALREADY_EXISTS (err u117))
(define-constant ERR_INVALID_SCHEMA_FORMAT (err u118))
(define-constant ERR_SCHEMA_VERSION_MISMATCH (err u119))
(define-constant ERR_CREDENTIAL_SCHEMA_MISMATCH (err u120))
(define-constant ERR_DELEGATION_NOT_FOUND (err u121))
(define-constant ERR_DELEGATION_EXPIRED (err u122))
(define-constant ERR_DELEGATION_ALREADY_EXISTS (err u123))
(define-constant ERR_INVALID_DELEGATION_PERIOD (err u124))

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

(define-map recovery-guardians
  { identity: principal, guardian: principal }
  { 
    added-at: uint,
    is-active: bool
  }
)

(define-map recovery-requests
  { identity: principal, request-id: uint }
  {
    new-public-key: (string-ascii 64),
    threshold: uint,
    confirmations: uint,
    initiated-at: uint,
    expires-at: uint,
    is-completed: bool
  }
)

(define-map recovery-confirmations
  { request-id: uint, guardian: principal }
  { confirmed-at: uint }
)

(define-map guardian-count
  { identity: principal }
  { count: uint }
)

(define-data-var next-recovery-id uint u0)

(define-map batch-operations
  { batch-id: uint }
  {
    issuer: principal,
    total-count: uint,
    success-count: uint,
    processed-at: uint,
    is-completed: bool
  }
)

(define-map batch-credentials
  { batch-id: uint, index: uint }
  { credential-id: (string-ascii 64) }
)

(define-data-var next-batch-id uint u0)
(define-data-var max-batch-size uint u10)

(define-map credential-schemas
  { schema-id: (string-ascii 32) }
  {
    name: (string-ascii 64),
    description: (string-ascii 256),
    version: uint,
    creator: principal,
    required-fields: (list 5 (string-ascii 32)),
    field-types: (list 5 (string-ascii 16)),
    created-at: uint,
    is-active: bool
  }
)

(define-map schema-versions
  { schema-id: (string-ascii 32), version: uint }
  {
    previous-version: uint,
    created-at: uint,
    is-deprecated: bool
  }
)

(define-map credential-schema-mapping
  { credential-id: (string-ascii 64) }
  { 
    schema-id: (string-ascii 32),
    schema-version: uint
  }
)

(define-data-var next-schema-version uint u1)

(define-map credential-delegations
  { credential-id: (string-ascii 64), delegate: principal }
  {
    delegator: principal,
    granted-at: uint,
    expires-at: uint,
    is-active: bool,
    access-level: (string-ascii 16)
  }
)

(define-map delegator-delegations
  { delegator: principal, credential-id: (string-ascii 64) }
  { total-delegates: uint }
)

(define-map delegate-credentials
  { delegate: principal, credential-id: (string-ascii 64) }
  { exists: bool }
)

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

(define-public (add-recovery-guardian (guardian principal))
  (let (
    (caller tx-sender)
    (current-count (default-to u0 (get count (map-get? guardian-count { identity: caller }))))
  )
    (asserts! (is-some (map-get? identities { did: caller })) ERR_IDENTITY_NOT_FOUND)
    (asserts! (is-none (map-get? recovery-guardians { identity: caller, guardian: guardian })) ERR_GUARDIAN_ALREADY_EXISTS)
    (asserts! (not (is-eq caller guardian)) ERR_NOT_AUTHORIZED)
    
    (map-set recovery-guardians
      { identity: caller, guardian: guardian }
      {
        added-at: stacks-block-height,
        is-active: true
      }
    )
    
    (map-set guardian-count
      { identity: caller }
      { count: (+ current-count u1) }
    )
    
    (ok true)
  )
)

(define-public (remove-recovery-guardian (guardian principal))
  (let (
    (caller tx-sender)
    (current-count (default-to u0 (get count (map-get? guardian-count { identity: caller }))))
  )
    (asserts! (is-some (map-get? identities { did: caller })) ERR_IDENTITY_NOT_FOUND)
    (match (map-get? recovery-guardians { identity: caller, guardian: guardian })
      guardian-data
      (begin
        (asserts! (get is-active guardian-data) ERR_GUARDIAN_NOT_FOUND)
        (map-set recovery-guardians
          { identity: caller, guardian: guardian }
          (merge guardian-data { is-active: false })
        )
        (map-set guardian-count
          { identity: caller }
          { count: (- current-count u1) }
        )
        (ok true)
      )
      ERR_GUARDIAN_NOT_FOUND
    )
  )
)

(define-public (initiate-recovery (identity principal) (new-public-key (string-ascii 64)) (threshold uint))
  (let (
    (caller tx-sender)
    (guardian-total (default-to u0 (get count (map-get? guardian-count { identity: identity }))))
    (recovery-id (var-get next-recovery-id))
  )
    (asserts! (is-some (map-get? identities { did: identity })) ERR_IDENTITY_NOT_FOUND)
    (asserts! (is-some (map-get? recovery-guardians { identity: identity, guardian: caller })) ERR_NOT_AUTHORIZED)
    (asserts! (> threshold u0) ERR_INVALID_RECOVERY_THRESHOLD)
    (asserts! (<= threshold guardian-total) ERR_INVALID_RECOVERY_THRESHOLD)
    (asserts! (>= guardian-total u1) ERR_INSUFFICIENT_GUARDIANS)
    
    (var-set next-recovery-id (+ recovery-id u1))
    
    (map-set recovery-requests
      { identity: identity, request-id: recovery-id }
      {
        new-public-key: new-public-key,
        threshold: threshold,
        confirmations: u1,
        initiated-at: stacks-block-height,
        expires-at: (+ stacks-block-height u1440),
        is-completed: false
      }
    )
    
    (map-set recovery-confirmations
      { request-id: recovery-id, guardian: caller }
      { confirmed-at: stacks-block-height }
    )
    
    (ok recovery-id)
  )
)

(define-public (confirm-recovery (identity principal) (request-id uint))
  (let (
    (caller tx-sender)
  )
    (asserts! (is-some (map-get? recovery-guardians { identity: identity, guardian: caller })) ERR_NOT_AUTHORIZED)
    (asserts! (is-none (map-get? recovery-confirmations { request-id: request-id, guardian: caller })) ERR_RECOVERY_ALREADY_CONFIRMED)
    
    (match (map-get? recovery-requests { identity: identity, request-id: request-id })
      request-data
      (begin
        (asserts! (not (get is-completed request-data)) ERR_RECOVERY_NOT_ACTIVE)
        (asserts! (> (get expires-at request-data) stacks-block-height) ERR_RECOVERY_NOT_ACTIVE)
        
        (let ((new-confirmations (+ (get confirmations request-data) u1)))
          (map-set recovery-confirmations
            { request-id: request-id, guardian: caller }
            { confirmed-at: stacks-block-height }
          )
          
          (map-set recovery-requests
            { identity: identity, request-id: request-id }
            (merge request-data { confirmations: new-confirmations })
          )
          
          (if (>= new-confirmations (get threshold request-data))
            (begin
              (map-set recovery-requests
                { identity: identity, request-id: request-id }
                (merge request-data { 
                  confirmations: new-confirmations,
                  is-completed: true 
                })
              )
              (match (map-get? identities { did: identity })
                identity-data
                (begin
                  (map-set identities
                    { did: identity }
                    (merge identity-data {
                      public-key: (get new-public-key request-data),
                      updated-at: stacks-block-height
                    })
                  )
                  (ok true)
                )
                ERR_IDENTITY_NOT_FOUND
              )
            )
            (ok false)
          )
        )
      )
      ERR_RECOVERY_NOT_ACTIVE
    )
  )
)

(define-read-only (get-recovery-guardians (identity principal))
  (map-get? guardian-count { identity: identity })
)

(define-read-only (is-recovery-guardian (identity principal) (guardian principal))
  (match (map-get? recovery-guardians { identity: identity, guardian: guardian })
    guardian-data (get is-active guardian-data)
    false
  )
)

(define-read-only (get-recovery-request (identity principal) (request-id uint))
  (map-get? recovery-requests { identity: identity, request-id: request-id })
)

(define-read-only (has-confirmed-recovery (request-id uint) (guardian principal))
  (is-some (map-get? recovery-confirmations { request-id: request-id, guardian: guardian }))
)

(define-public (batch-issue-credentials
  (recipients (list 10 {
    holder: principal,
    credential-type: (string-ascii 32),
    data-hash: (string-ascii 64),
    expires-at: uint
  }))
)
  (let (
    (issuer tx-sender)
    (batch-id (var-get next-batch-id))
    (batch-length (len recipients))
  )
    (asserts! (> batch-length u0) ERR_BATCH_EMPTY)
    (asserts! (<= batch-length (var-get max-batch-size)) ERR_BATCH_TOO_LARGE)
    (asserts! (is-trusted-issuer issuer) ERR_INVALID_ISSUER)
    
    (var-set next-batch-id (+ batch-id u1))
    
    (map-set batch-operations
      { batch-id: batch-id }
      {
        issuer: issuer,
        total-count: batch-length,
        success-count: u0,
        processed-at: stacks-block-height,
        is-completed: false
      }
    )
    
    (let ((result (fold process-batch-credential recipients { batch-id: batch-id, index: u0, success-count: u0, issuer: issuer })))
      (map-set batch-operations
        { batch-id: batch-id }
        {
          issuer: issuer,
          total-count: batch-length,
          success-count: (get success-count result),
          processed-at: stacks-block-height,
          is-completed: true
        }
      )
      (ok { batch-id: batch-id, success-count: (get success-count result), total-count: batch-length })
    )
  )
)

(define-public (batch-revoke-credentials (credential-ids (list 10 (string-ascii 64))))
  (let (
    (issuer tx-sender)
    (batch-length (len credential-ids))
  )
    (asserts! (> batch-length u0) ERR_BATCH_EMPTY)
    (asserts! (<= batch-length (var-get max-batch-size)) ERR_BATCH_TOO_LARGE)
    
    (let ((result (fold process-batch-revocation credential-ids { success-count: u0, issuer: issuer })))
      (ok { success-count: (get success-count result), total-count: batch-length })
    )
  )
)

(define-public (set-max-batch-size (new-size uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (asserts! (> new-size u0) ERR_INVALID_RECOVERY_THRESHOLD)
    (var-set max-batch-size new-size)
    (ok true)
  )
)

(define-read-only (get-batch-operation (batch-id uint))
  (map-get? batch-operations { batch-id: batch-id })
)

(define-read-only (get-batch-credential (batch-id uint) (index uint))
  (map-get? batch-credentials { batch-id: batch-id, index: index })
)

(define-read-only (get-max-batch-size)
  (var-get max-batch-size)
)

(define-private (process-batch-credential
  (recipient {
    holder: principal,
    credential-type: (string-ascii 32),
    data-hash: (string-ascii 64),
    expires-at: uint
  })
  (state { batch-id: uint, index: uint, success-count: uint, issuer: principal })
)
  (let (
    (holder (get holder recipient))
    (credential-type (get credential-type recipient))
    (data-hash (get data-hash recipient))
    (expires-at (get expires-at recipient))
    (issuer (get issuer state))
    (credential-id (generate-credential-id))
    (current-index (get index state))
    (current-success (get success-count state))
  )
    (if (and
          (is-some (map-get? identities { did: holder }))
          (> expires-at stacks-block-height)
        )
      (begin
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
        
        (map-set batch-credentials
          { batch-id: (get batch-id state), index: current-index }
          { credential-id: credential-id }
        )
        
        { batch-id: (get batch-id state), index: (+ current-index u1), success-count: (+ current-success u1), issuer: issuer }
      )
      { batch-id: (get batch-id state), index: (+ current-index u1), success-count: current-success, issuer: issuer }
    )
  )
)

(define-private (process-batch-revocation
  (credential-id (string-ascii 64))
  (state { success-count: uint, issuer: principal })
)
  (let (
    (issuer (get issuer state))
    (current-success (get success-count state))
  )
    (match (map-get? credentials { credential-id: credential-id })
      credential-data
      (if (is-eq (get issuer credential-data) issuer)
        (begin
          (map-set credentials
            { credential-id: credential-id }
            (merge credential-data { is-revoked: true })
          )
          { success-count: (+ current-success u1), issuer: issuer }
        )
        { success-count: current-success, issuer: issuer }
      )
      { success-count: current-success, issuer: issuer }
    )
  )
)

(define-public (register-credential-schema
  (schema-id (string-ascii 32))
  (name (string-ascii 64))
  (description (string-ascii 256))
  (required-fields (list 5 (string-ascii 32)))
  (field-types (list 5 (string-ascii 16)))
)
  (let (
    (creator tx-sender)
    (current-version (var-get next-schema-version))
  )
    (asserts! (is-trusted-issuer creator) ERR_INVALID_ISSUER)
    (asserts! (is-none (map-get? credential-schemas { schema-id: schema-id })) ERR_SCHEMA_ALREADY_EXISTS)
    (asserts! (is-eq (len required-fields) (len field-types)) ERR_INVALID_SCHEMA_FORMAT)
    (asserts! (> (len required-fields) u0) ERR_INVALID_SCHEMA_FORMAT)
    
    (map-set credential-schemas
      { schema-id: schema-id }
      {
        name: name,
        description: description,
        version: current-version,
        creator: creator,
        required-fields: required-fields,
        field-types: field-types,
        created-at: stacks-block-height,
        is-active: true
      }
    )
    
    (map-set schema-versions
      { schema-id: schema-id, version: current-version }
      {
        previous-version: u0,
        created-at: stacks-block-height,
        is-deprecated: false
      }
    )
    
    (var-set next-schema-version (+ current-version u1))
    (ok schema-id)
  )
)

(define-public (update-credential-schema
  (schema-id (string-ascii 32))
  (name (string-ascii 64))
  (description (string-ascii 256))
  (required-fields (list 5 (string-ascii 32)))
  (field-types (list 5 (string-ascii 16)))
)
  (let (
    (creator tx-sender)
    (current-version (var-get next-schema-version))
  )
    (match (map-get? credential-schemas { schema-id: schema-id })
      schema-data
      (begin
        (asserts! (is-eq (get creator schema-data) creator) ERR_NOT_AUTHORIZED)
        (asserts! (is-eq (len required-fields) (len field-types)) ERR_INVALID_SCHEMA_FORMAT)
        (asserts! (> (len required-fields) u0) ERR_INVALID_SCHEMA_FORMAT)
        
        (let ((previous-version (get version schema-data)))
          (map-set schema-versions
            { schema-id: schema-id, version: previous-version }
            {
              previous-version: previous-version,
              created-at: (get created-at schema-data),
              is-deprecated: true
            }
          )
          
          (map-set credential-schemas
            { schema-id: schema-id }
            {
              name: name,
              description: description,
              version: current-version,
              creator: creator,
              required-fields: required-fields,
              field-types: field-types,
              created-at: stacks-block-height,
              is-active: true
            }
          )
          
          (map-set schema-versions
            { schema-id: schema-id, version: current-version }
            {
              previous-version: previous-version,
              created-at: stacks-block-height,
              is-deprecated: false
            }
          )
          
          (var-set next-schema-version (+ current-version u1))
          (ok current-version)
        )
      )
      ERR_SCHEMA_NOT_FOUND
    )
  )
)

(define-public (deactivate-credential-schema (schema-id (string-ascii 32)))
  (let ((creator tx-sender))
    (match (map-get? credential-schemas { schema-id: schema-id })
      schema-data
      (begin
        (asserts! (is-eq (get creator schema-data) creator) ERR_NOT_AUTHORIZED)
        (map-set credential-schemas
          { schema-id: schema-id }
          (merge schema-data { is-active: false })
        )
        (ok true)
      )
      ERR_SCHEMA_NOT_FOUND
    )
  )
)

(define-public (issue-schema-credential
  (holder principal)
  (schema-id (string-ascii 32))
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
    
    (match (map-get? credential-schemas { schema-id: schema-id })
      schema-data
      (begin
        (asserts! (get is-active schema-data) ERR_SCHEMA_NOT_FOUND)
        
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
        
        (map-set credential-schema-mapping
          { credential-id: credential-id }
          {
            schema-id: schema-id,
            schema-version: (get version schema-data)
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
      ERR_SCHEMA_NOT_FOUND
    )
  )
)

(define-read-only (get-credential-schema (schema-id (string-ascii 32)))
  (map-get? credential-schemas { schema-id: schema-id })
)

(define-read-only (get-schema-version (schema-id (string-ascii 32)) (version uint))
  (map-get? schema-versions { schema-id: schema-id, version: version })
)

(define-read-only (get-credential-schema-mapping (credential-id (string-ascii 64)))
  (map-get? credential-schema-mapping { credential-id: credential-id })
)

(define-read-only (is-schema-active (schema-id (string-ascii 32)))
  (match (map-get? credential-schemas { schema-id: schema-id })
    schema-data (get is-active schema-data)
    false
  )
)

(define-read-only (validate-credential-against-schema (credential-id (string-ascii 64)) (schema-id (string-ascii 32)))
  (match (map-get? credential-schema-mapping { credential-id: credential-id })
    mapping-data
    (is-eq (get schema-id mapping-data) schema-id)
    false
  )
)

(define-public (delegate-credential-access
  (credential-id (string-ascii 64))
  (delegate principal)
  (expires-at uint)
  (access-level (string-ascii 16))
)
  (let (
    (delegator tx-sender)
    (current-delegates (default-to u0 (get total-delegates (map-get? delegator-delegations { delegator: delegator, credential-id: credential-id }))))
  )
    (asserts! (is-some (map-get? credentials { credential-id: credential-id })) ERR_CREDENTIAL_NOT_FOUND)
    (match (map-get? credentials { credential-id: credential-id })
      credential-data
      (begin
        (asserts! (is-eq (get holder credential-data) delegator) ERR_NOT_AUTHORIZED)
        (asserts! (not (get is-revoked credential-data)) ERR_CREDENTIAL_REVOKED)
        (asserts! (> expires-at stacks-block-height) ERR_INVALID_DELEGATION_PERIOD)
        (asserts! (is-none (map-get? credential-delegations { credential-id: credential-id, delegate: delegate })) ERR_DELEGATION_ALREADY_EXISTS)
        
        (map-set credential-delegations
          { credential-id: credential-id, delegate: delegate }
          {
            delegator: delegator,
            granted-at: stacks-block-height,
            expires-at: expires-at,
            is-active: true,
            access-level: access-level
          }
        )
        
        (map-set delegator-delegations
          { delegator: delegator, credential-id: credential-id }
          { total-delegates: (+ current-delegates u1) }
        )
        
        (map-set delegate-credentials
          { delegate: delegate, credential-id: credential-id }
          { exists: true }
        )
        
        (ok true)
      )
      ERR_CREDENTIAL_NOT_FOUND
    )
  )
)

(define-public (revoke-delegation
  (credential-id (string-ascii 64))
  (delegate principal)
)
  (let (
    (delegator tx-sender)
    (current-delegates (default-to u0 (get total-delegates (map-get? delegator-delegations { delegator: delegator, credential-id: credential-id }))))
  )
    (match (map-get? credential-delegations { credential-id: credential-id, delegate: delegate })
      delegation-data
      (begin
        (asserts! (is-eq (get delegator delegation-data) delegator) ERR_NOT_AUTHORIZED)
        (asserts! (get is-active delegation-data) ERR_DELEGATION_NOT_FOUND)
        
        (map-set credential-delegations
          { credential-id: credential-id, delegate: delegate }
          (merge delegation-data { is-active: false })
        )
        
        (map-set delegator-delegations
          { delegator: delegator, credential-id: credential-id }
          { total-delegates: (- current-delegates u1) }
        )
        
        (ok true)
      )
      ERR_DELEGATION_NOT_FOUND
    )
  )
)

(define-public (revoke-all-delegations (credential-id (string-ascii 64)))
  (let ((delegator tx-sender))
    (match (map-get? credentials { credential-id: credential-id })
      credential-data
      (begin
        (asserts! (is-eq (get holder credential-data) delegator) ERR_NOT_AUTHORIZED)
        
        (map-set delegator-delegations
          { delegator: delegator, credential-id: credential-id }
          { total-delegates: u0 }
        )
        
        (ok true)
      )
      ERR_CREDENTIAL_NOT_FOUND
    )
  )
)

(define-read-only (get-delegation
  (credential-id (string-ascii 64))
  (delegate principal)
)
  (map-get? credential-delegations { credential-id: credential-id, delegate: delegate })
)

(define-read-only (is-delegated-access-valid
  (credential-id (string-ascii 64))
  (delegate principal)
)
  (match (map-get? credential-delegations { credential-id: credential-id, delegate: delegate })
    delegation-data
    (and
      (get is-active delegation-data)
      (> (get expires-at delegation-data) stacks-block-height)
    )
    false
  )
)

(define-read-only (has-delegated-access
  (credential-id (string-ascii 64))
  (delegate principal)
)
  (is-some (map-get? delegate-credentials { delegate: delegate, credential-id: credential-id }))
)

(define-read-only (get-total-delegations
  (delegator principal)
  (credential-id (string-ascii 64))
)
  (map-get? delegator-delegations { delegator: delegator, credential-id: credential-id })
)

(define-read-only (verify-delegate-credential-access
  (credential-id (string-ascii 64))
  (delegate principal)
)
  (match (map-get? credential-delegations { credential-id: credential-id, delegate: delegate })
    delegation-data
    (if (and
          (get is-active delegation-data)
          (> (get expires-at delegation-data) stacks-block-height)
        )
      (match (map-get? credentials { credential-id: credential-id })
        credential-data
        (and
          (not (get is-revoked credential-data))
          (> (get expires-at credential-data) stacks-block-height)
        )
        false
      )
      false
    )
    false
  )
)

(define-private (generate-credential-id)
  (let ((nonce (var-get next-credential-nonce)))
    (var-set next-credential-nonce (+ nonce u1))
    (int-to-ascii (+ (* stacks-block-height u1000000) nonce))
  )
)

(define-constant ERR_ENDORSEMENT_NOT_FOUND (err u125))
(define-constant ERR_ENDORSEMENT_ALREADY_EXISTS (err u126))
(define-constant ERR_ENDORSEMENT_EXPIRED (err u127))

(define-map credential-endorsements
  { credential-id: (string-ascii 64), endorser: principal }
  {
    endorsement-hash: (string-ascii 64),
    granted-at: uint,
    expires-at: uint,
    is-active: bool
  }
)

(define-map endorser-endorsements
  { endorser: principal, credential-id: (string-ascii 64) }
  { exists: bool }
)

(define-map endorsements-count
  { endorser: principal }
  { count: uint }
)

(define-public (endorse-credential
  (credential-id (string-ascii 64))
  (endorsement-hash (string-ascii 64))
  (expires-at uint)
)
  (let (
    (endorser tx-sender)
    (current-count (default-to u0 (get count (map-get? endorsements-count { endorser: endorser }))))
  )
    (match (map-get? credentials { credential-id: credential-id })
      credential-data
      (begin
        (asserts! (not (get is-revoked credential-data)) ERR_CREDENTIAL_REVOKED)
        (asserts! (> (get expires-at credential-data) stacks-block-height) ERR_CREDENTIAL_EXPIRED)
        (asserts! (is-none (map-get? credential-endorsements { credential-id: credential-id, endorser: endorser })) ERR_ENDORSEMENT_ALREADY_EXISTS)
        (asserts! (> expires-at stacks-block-height) ERR_ENDORSEMENT_EXPIRED)
        (map-set credential-endorsements
          { credential-id: credential-id, endorser: endorser }
          {
            endorsement-hash: endorsement-hash,
            granted-at: stacks-block-height,
            expires-at: expires-at,
            is-active: true
          }
        )
        (map-set endorser-endorsements
          { endorser: endorser, credential-id: credential-id }
          { exists: true }
        )
        (map-set endorsements-count
          { endorser: endorser }
          { count: (+ current-count u1) }
        )
        (ok true)
      )
      ERR_CREDENTIAL_NOT_FOUND
    )
  )
)

(define-public (revoke-endorsement (credential-id (string-ascii 64)))
  (let (
    (endorser tx-sender)
    (current-count (default-to u0 (get count (map-get? endorsements-count { endorser: endorser }))))
  )
    (match (map-get? credential-endorsements { credential-id: credential-id, endorser: endorser })
      endorsement-data
      (begin
        (asserts! (get is-active endorsement-data) ERR_ENDORSEMENT_NOT_FOUND)
        (map-set credential-endorsements
          { credential-id: credential-id, endorser: endorser }
          (merge endorsement-data { is-active: false })
        )
        (map-set endorser-endorsements
          { endorser: endorser, credential-id: credential-id }
          { exists: false }
        )
        (map-set endorsements-count
          { endorser: endorser }
          { count: (if (> current-count u0) (- current-count u1) u0) }
        )
        (ok true)
      )
      ERR_ENDORSEMENT_NOT_FOUND
    )
  )
)

(define-read-only (verify-endorsement
  (credential-id (string-ascii 64))
  (endorser principal)
)
  (match (map-get? credential-endorsements { credential-id: credential-id, endorser: endorser })
    endorsement-data
    (if (and
          (get is-active endorsement-data)
          (> (get expires-at endorsement-data) stacks-block-height)
        )
      (match (map-get? credentials { credential-id: credential-id })
        credential-data
        (and
          (not (get is-revoked credential-data))
          (> (get expires-at credential-data) stacks-block-height)
        )
        false
      )
      false
    )
    false
  )
)

(define-read-only (get-endorsement
  (credential-id (string-ascii 64))
  (endorser principal)
)
  (map-get? credential-endorsements { credential-id: credential-id, endorser: endorser })
)

(define-read-only (has-endorsed
  (endorser principal)
  (credential-id (string-ascii 64))
)
  (match (map-get? endorser-endorsements { endorser: endorser, credential-id: credential-id })
    record (get exists record)
    false
  )
)

(define-read-only (get-endorsements-count (endorser principal))
  (map-get? endorsements-count { endorser: endorser })
)
