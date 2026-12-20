# Seal presentations: colour, grey and black-and-white

Use the colour seal. Grey and black-and-white seals are for places that cannot show colour, such as e-ink screens, laser engraving or receipt printers.

Grey (`grey/v1`) and black-and-white (`mono/v1`) are a draft addition, not yet part of BRC-145. Their background follows the colour seal's: a seal whose colour version has a light ground is drawn on white, and one whose colour version has a dark ground is drawn on black with the grey levels and textures inverted. Each grey or black-and-white image is drawn from the anchor, never converted from the colour image.

Every code below was checked by running the command shown.

## Seal 1: light ground

- Input data, verbatim: `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2`, encoded as text (NFC, UTF-8).
- Kind: `address`, which resolves to 72 cells, k = 1, motif = 51 (tier t1).
- Full ik1 code: `ik112cf1aaca7ef50793d990e94c9ae889af6f9e8fdfc28b2f9a72d4028bde05dcd`
- Palette class 3, light ground.
- Reproduce the base colour seal:

```
cd python && python3 -m inkan_standard.verify seal --data '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2' --kind address --render seal.png
```

| File | Presentation |
|---|---|
| `address-light-colour-v3.png` | Colour seal, Seal v3 (the base seal, identical to the command's output) |
| `address-light-grey-v1.png` | `grey/v1`, white ground (draft) |
| `address-light-mono-v1.png` | `mono/v1`, white ground, black marks (draft) |

## Seal 2: dark ground

- Input data, verbatim: `Inkan`, encoded as text (NFC, UTF-8).
- Kind: `generic`, an open kind that resolves to 48 cells, k = 2, motif = 7 (tier t2).
- Full ik1 code: `ik175114b47cd671563a35016dfacc0faaa95755e85d6c68973d2948b853585829f`
- Palette class 4, dark ground.
- Reproduce the base colour seal:

```
cd python && python3 -m inkan_standard.verify seal --data 'Inkan' --kind generic --render seal.png
```

| File | Presentation |
|---|---|
| `text-inkan-dark-colour-v3.png` | Colour seal, Seal v3 (the base seal, identical to the command's output) |
| `text-inkan-dark-grey-v1.png` | `grey/v1`, black ground, levels inverted (draft) |
| `text-inkan-dark-mono-v1.png` | `mono/v1`, black ground, white marks (draft) |

The colour files are byte-identical to the command's output with `--no-tag` added; without it the command embeds the code as an `iTXt` hint, which does not change a pixel.
