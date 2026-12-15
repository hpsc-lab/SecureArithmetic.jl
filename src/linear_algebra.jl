# General homomorphic matrix multiplication `C = A·B` for arbitrary shapes `A_{m×l} · B_{l×n}`,
# implementing the enhanced HEGMM algorithm (Algorithm 2) of Gao et al., "Secure and efficient
# general matrix multiplication on cloud using homomorphic encryption", J. Supercomputing 2024
# (https://doi.org/10.1007/s11227-024-06428-8), which generalizes the square/rectangular E2DM
# algorithm of Jiang et al. 2018 (https://eprint.iacr.org/2018/1041.pdf).
#
# For `C_{m×n} = A_{m×l} · B_{l×n}` the method is  C = Σ_{k} (ε^k ∘ σ(A)) ⊙ (ω^k ∘ τ(B))  with
# σ/τ the row/column pre-rotations and ε/ω the column/row shift-and-tile operators. The enhanced
# variant tiles the smallest-dimension operand and folds the result, so only `p = min(m, l, n)`
# homomorphic multiplications are performed (one per loop iteration), at a multiplicative depth of
# 1M+2C — the square case `m = l = n` reduces to E2DM exactly.
#
# Everything runs on the packed layout, flattened column-major. All padded dimensions are powers
# of two: `M, L, N = next_power_of_two(m, l, n)` capped at `max_block_size`. The transforms work on
# a `Rg × Cg` grid with `Rg = max(M, L)`, `Cg = max(L, N)`, cyclic over `storage = max(slots, Rg·Cg)`
# whole blocks, so every operation below is a 1D `circshift` (level-free) plus a plaintext mask.

# The source index (within one `Rg × Cg` block, column-major) that σ(A) and τ(B) read from the
# native packed operand block. `A` is tiled to `Rg` rows with period `M` and `B` to `Cg` columns
# with period `N`, which is what lets the enhanced fold complete the inner sum.
matmul_sigma_source(q, M, L, Rg) = (q % M) + M * mod(q % Rg + q ÷ Rg, L)          # σ(A): A[i%M, (i+c)%L]
matmul_tau_source(q, L, N, Rg)   = mod(q % Rg + q ÷ Rg, L) + L * mod(q ÷ Rg, N)   # τ(B): B[(r+j)%L, j%N]

# The grid and loop parameters derived from the padded dimensions.
function matmul_grid(M, L, N)
    Rg = max(M, L)
    Cg = max(L, N)
    (Rg, Cg, Rg * Cg, min(M, L, N))
end

"""
Returns the unique `circshift` amounts that `row_mat_times_mat` applies to the flattened arrays,
for a left operand of *padded* shape `(M, L)` and a right operand of *padded* shape `(L, N)`.

`row_mat_times_mat` brings every operand block onto a common storage of whole `Rg·Cg` blocks
(`Rg = max(M, L)`, `Cg = max(L, N)`) before any rotation, so each amount below is a 1D `circshift`
on that storage. The amounts are listed in the order the kernel performs them and **this function
must be kept in sync with `row_mat_times_mat`** — the fresh-context tests in `test_packed.jl`
fail if it reports fewer shifts than the kernel uses.
"""
function compute_matrix_multiplication_shifts(M::Integer, L::Integer, N::Integer)
    Rg, _, P, p = matmul_grid(M, L, N)
    shifts = Int[]

    # σ(A) and τ(B) linear transforms: one masked rotation per distinct diagonal.
    for q in 0:P-1
        push!(shifts, -mod(matmul_sigma_source(q, M, L, Rg) - q, P))
        push!(shifts, -mod(matmul_tau_source(q, L, N, Rg) - q, P))
    end

    # ε^k (column shift of σ(A)) and ω^k (masked row shift of τ(B)), k = 0 … p-1.
    for k in 0:p-1
        push!(shifts, -(k * Rg))
    end
    for k in 1:p-1
        push!(shifts, -k, -(k - Rg))
    end

    # Fold that completes the inner sum when fewer than `L` iterations were performed.
    if N < L && N <= M              # n is the smallest dimension: fold column blocks
        s = N
        while s < L
            push!(shifts, -(s * Rg))
            s *= 2
        end
    elseif M < L                    # m is the smallest dimension: fold row blocks
        s = M
        while s < L
            push!(shifts, -s)
            s *= 2
        end
    end

    # Repack of the `Rg × Cg` result into an `M × N` tiled block, only needed when `Rg > M`.
    if Rg > M
        for j in 0:N-1
            push!(shifts, -((Rg - M) * j))
        end
        s = M * N
        while s < P
            push!(shifts, -s)
            s *= 2
        end
    end

    unique(shifts)
end

"""
    init_matrix_multiplication!(context::SecureContext, private_key::PrivateKey,
                                shape_a, shape_b; packed = false)

Generate the rotation keys required to compute the matrix product `a * b` using the
`private_key`, and store them in the given `context`. `shape_a` and `shape_b` are the
*unpadded* shapes of the two operands, given in the same order as in `a * b`: `shape_a` is
`(m, l)` and `shape_b` is `(l, n)` for a matrix or `(l,)` for a vector. The only requirement
on the shapes is that the contraction dimensions agree, i.e. `shape_a[2] == shape_b[1]`.

Matrix multiplication always runs on the packed layout, so the shifts are those of the
dimensions rounded up to the next power of two. Only the shifts the multiplication algorithm
actually performs are initialized, see [`compute_matrix_multiplication_shifts`](@ref).

`packed` states whether *both* operands are already in packed layout. With `packed = false`,
the keys of [`init_packing!`](@ref) are generated for both operand shapes and those of
[`init_unpacking!`](@ref) for the shape of the result, because a product of flat operands has to
convert its operands first and unpacks its result again. Note that
[`init_multiplication!`](@ref) is required for matrix multiplication as well.

See also: [`SecureContext`](@ref), [`PrivateKey`](@ref), [`init_multiplication!`](@ref),
[`init_packing!`](@ref), [`init_unpacking!`](@ref), [`init_rotation!`](@ref)
"""
function init_matrix_multiplication!(context::SecureContext, private_key::PrivateKey,
                                     shape_a, shape_b; packed = false)
    if !(length(shape_b) in (1, 2))
        throw(DimensionMismatch("second operand must be a matrix or a vector, " *
                                "got shape $shape_b"))
    end
    if length(shape_a) != 2
        throw(DimensionMismatch("first operand must be a matrix, got shape $shape_a"))
    end
    m = shape_a[1]
    l = shape_a[2]
    # A vector operand is multiplied as an l×1 matrix
    n = length(shape_b) == 1 ? 1 : shape_b[2]
    if m < 1 || l < 1 || n < 1
        throw(DimensionMismatch("operands must not be empty, got shapes $shape_a and $shape_b"))
    end
    if shape_b[1] != l
        throw(DimensionMismatch("contraction dimensions must agree: first operand has $l " *
                                "columns, second operand has $(shape_b[1]) rows"))
    end

    # `*` converts a flat operand with `as_packed` and unpacks the result again with
    # `as_unpacked`, both of which rotate, so those keys are part of what a product of flat
    # operands needs.
    if !packed
        result_shape = length(shape_b) == 1 ? (Int(m),) : (Int(m), Int(n))
        init_packing!(context, private_key, (Int(m), Int(l)))
        init_packing!(context, private_key,
                      length(shape_b) == 1 ? (Int(l),) : (Int(l), Int(n)))
        init_unpacking!(context, private_key, result_shape)
    end

    # The algorithm runs on the padded dimensions of one block, which are powers of two.
    slots = slot_count(context)
    M = min(next_power_of_two(m), max_block_size(slots))
    L = min(next_power_of_two(l), max_block_size(slots))
    N = min(next_power_of_two(n), max_block_size(slots))
    _, _, block, _ = matmul_grid(M, L, N)

    init_rotation!(context, private_key, max(slots, block),
                   compute_matrix_multiplication_shifts(M, L, N)...)
end

"""
    row_mat_times_mat(sm1, sm2)

Compute the matrix product `sm1 * sm2`, i.e. `sm1` is the left operand of shape `(m, l)` and `sm2`
the right operand of shape `(l, n)`, both in packed (column-major) layout. Returns the product of
shape `(m, n)` in packed layout.

Implements the enhanced HEGMM algorithm (Algorithm 2 of Gao et al. 2024, see the file header): for
each result block it computes `Σ_k (ε^k ∘ σ(sm1)) ⊙ (ω^k ∘ τ(sm2))` over `p = min(m, l, n)`
iterations and folds the partial sums, so only `p` homomorphic multiplications are used at a
multiplicative depth of 1M+2C. A matrix cut into several blocks is multiplied block-wise,
`C_ij = Σ_k A_ik · B_kj`, with each block product computed by the same routine.

`*` converts a flat operand with `as_packed` first and unpacks the result again with `as_unpacked`,
so that a product keeps the layout of its operands.
"""
function row_mat_times_mat(sm1, sm2)
    # Unpadded dimensions first, so error messages talk about the shapes the caller passed.
    if size(sm2) != (size(sm1, 2), size(sm2, 2))
        throw(DimensionMismatch("contraction dimensions must agree: left operand is " *
                                "$(size(sm1, 1))×$(size(sm1, 2)), right operand is " *
                                "$(size(sm2, 1))×$(size(sm2, 2))"))
    end
    m, n = size(sm1, 1), size(sm2, 2)

    # Padded dimensions of one block (powers of two by construction).
    M = sm1.padded_shape[1]
    L = sm1.padded_shape[2]
    N = sm2.padded_shape[2]
    Rg, _, P, p = matmul_grid(M, L, N)

    ctx = sm1.array.context
    storage = max(slot_count(ctx), P)
    # Mask values are tiled with period P just like the data, so they are built from the
    # zero-based index *within* one block.
    block_indices = mod.(0:storage-1, P)

    # A masked-rotation linear transform: `out[o] = src[source(o)]`, grouped into one `circshift`
    # and one plaintext mask per distinct diagonal. Used for σ(A) and τ(B). The diagonals - the
    # `(shift, mask)` pairs - depend only on `source` and the block geometry, not on the operand,
    # so they are built once here as a *plan* and reused for every block the transform is applied
    # to (all A blocks share σ's plan, all B blocks share τ's). Rebuilding the masks per block
    # would re-encode the same plaintexts once per block; that encoding can cost more than the
    # homomorphic multiplies themselves, so it is hoisted out of the block loop.
    function linear_transform_plan(source)
        shift_of(q) = mod(source(q) - q, P)
        shifts = Int[]
        for q in 0:P-1
            s = shift_of(q)
            s in shifts || push!(shifts, s)
        end
        [(s, PlainArray(Float64[shift_of(q) == s ? 1 : 0 for q in block_indices], ctx))
         for s in shifts]
    end
    function apply_linear_transform(src, plan)
        out = nothing
        for (s, mask) in plan
            term = circshift(src, -s) .* mask
            out = out === nothing ? term : out + term
        end
        out
    end

    # Step 1: σ(A) (left) and τ(B) (right), each computed once per block and reused. The plans
    # (shift lists and encoded masks) are built once per call, not once per block.
    sigma_plan = linear_transform_plan(q -> matmul_sigma_source(q, M, L, Rg))
    tau_plan   = linear_transform_plan(q -> matmul_tau_source(q, L, N, Rg))
    sigma(block) = apply_linear_transform(block, sigma_plan)
    tau(block)   = apply_linear_transform(block, tau_plan)

    # Step 2: accumulate `Σ_{k=0}^{p-1} ε^k(σ(A)) ⊙ ω^k(τ(B))` on the `Rg × Cg` grid. ε^k is a
    # mask-free column shift of σ(A); ω^k is a masked row shift of τ(B); `k = 0` needs neither,
    # which keeps a matrix-times-vector product (`p = 1`) at a multiplicative depth of two. Both
    # ε^k and ω^k act on a single operand, so the `p` shifts of a block are built once and reused
    # for every block product the block takes part in (see the block loop below); only the
    # element-wise products stay inside that loop. The ω^k masks depend on `k` alone, not on the
    # block, so they too are built once here.
    keeps = [PlainArray(Float64[q % Rg < Rg - k ? 1 : 0 for q in block_indices], ctx) for k in 1:p-1]
    wraps = [PlainArray(Float64[q % Rg >= Rg - k ? 1 : 0 for q in block_indices], ctx) for k in 1:p-1]

    # The `p` column shifts ε^0..ε^{p-1} of one σ(A) block (ε^0 is the block itself).
    eps_shifts(sigma_a) = [k == 0 ? sigma_a : circshift(sigma_a, -(k * Rg)) for k in 0:p-1]
    # The `p` masked row shifts ω^0..ω^{p-1} of one τ(B) block (ω^0 is the block itself).
    function omega_shifts(tau_b)
        shifts = Vector{Any}(undef, p)
        shifts[1] = tau_b
        for k in 1:p-1
            shifts[k + 1] = circshift(tau_b, -k) .* keeps[k] + circshift(tau_b, -(k - Rg)) .* wraps[k]
        end
        shifts
    end

    # Step 3: fold the partial products into the full inner sum, then repack the `Rg × Cg` grid
    # into an `M × N` tiled block. Both the fold and the `Rg == M` repack are mask-free all-reduce
    # doublings; only the `Rg > M` (left operand taller than the inner dimension) repack masks.
    # Those `N` repack masks depend only on the geometry, so they too are built once here and
    # reused for every result block instead of being rebuilt inside `finish`.
    repack_masks = Rg > M ?
        [PlainArray(Float64[q < M * N && q ÷ M == j ? 1 : 0 for q in block_indices], ctx)
         for j in 0:N-1] : nothing
    function finish(raw)
        folded = raw
        if N < L && N <= M              # n smallest: fold `L/N` column blocks
            s = N
            while s < L
                folded = folded + circshift(folded, -(s * Rg))
                s *= 2
            end
        elseif M < L                    # m smallest: fold `L/M` row blocks
            s = M
            while s < L
                folded = folded + circshift(folded, -s)
                s *= 2
            end
        end

        if Rg == M
            result = folded
        else
            result = nothing
            for j in 0:N-1
                term = circshift(folded, -((Rg - M) * j)) .* repack_masks[j + 1]
                result = result === nothing ? term : result + term
            end
            s = M * N
            while s < P
                result = result + circshift(result, -s)
                s *= 2
            end
        end
        # Normalize the storage to the canonical result block length (`Rg·Cg` may exceed `M·N`).
        # When it already matches - every square / E2DM-equivalent block - skip the `resize`, as
        # it would only clone the ciphertexts without changing their length.
        target = max(slot_count(ctx), M * N)
        capacity(result) == target ? result : resize(result, target)
    end

    # A matrix cut into several blocks is multiplied block-wise, `C_ij = Σ_k A_ik · B_kj`. Every
    # rotation of the algorithm acts on a single operand, so each block is transformed once and
    # reused for every block product it is part of.
    blocks(a) = n_blocks(a) == 1 ? reshape([a.array], 1, 1) :
                reshape([storage_chunk(a.array, b) for b in 1:n_blocks(a)], block_grid(a)...)
    blocks_a = [replicate_storage(x, storage ÷ capacity(x)) for x in blocks(sm1)]
    blocks_b = [replicate_storage(x, storage ÷ capacity(x)) for x in blocks(sm2)]

    sigmas = [sigma(block) for block in blocks_a]   # σ of each block of the left operand
    taus   = [tau(block)   for block in blocks_b]   # τ of each block of the right operand

    n_rows, n_inner = size(sigmas)
    n_cols = size(taus, 2)
    # `C_ij = Σ_k Σ_t ε^t(σ(A_ik)) ⊙ ω^t(τ(B_kj))`. The `p` ε-shifts of each σ block in inner
    # column `k` are built once and reused for every result column `j`; the `p` ω-shifts of a τ
    # block `(k, j)` are built once and reused for every result row `i`. Only the element-wise
    # products stay in the innermost loop, so the shift-and-tile stage costs `O(blocks²)` rotations
    # rather than `O(blocks³)` - the same reuse the original E2DM kernel used.
    sums = Matrix{Any}(nothing, n_rows, n_cols)
    for k in 1:n_inner
        eps_k = [eps_shifts(sigmas[i, k]) for i in 1:n_rows]
        for j in 1:n_cols
            omega = omega_shifts(taus[k, j])
            for i in 1:n_rows, t in 1:p
                term = eps_k[i][t] .* omega[t]
                sums[i, j] = sums[i, j] === nothing ? term : sums[i, j] + term
            end
        end
    end
    results = [finish(sums[i, j]) for i in 1:n_rows, j in 1:n_cols]

    sm3 = length(results) == 1 ? only(results) : join_storage(vec(results))
    return pack_result(sm3, (m, n), (M, N))
end
