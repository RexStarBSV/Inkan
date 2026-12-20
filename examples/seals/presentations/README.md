# Seal presentations: colour, grey and black-and-white

Use the colour seal. Grey and black-and-white seals are for places that cannot show colour, such as e-ink screens, laser engraving or receipt printers.

Grey (`grey/v1`) and black-and-white (`mono/v1`) are a draft addition, not yet part of BRC-145. Their background follows the colour seal's: a seal whose colour version has a light ground is drawn on white, and one whose colour version has a dark ground is drawn on black with the grey levels and textures inverted. Each grey or black-and-white image is drawn from the anchor, never converted from the colour image.

The three seals are the ones on the repository's front page, with the same data and the same kind, so their codes are the codes shown there. Every image is drawn at scale 4 (896 x 896 pixels), the front page's size, and every code below was checked by running the command shown.

## Seal 1: the Inkan logo, light ground

- Input data, verbatim: `Inkan`, encoded as text (NFC, UTF-8).
- Kind: the default empty kind, shown as "(generic)" on the front page. It resolves to 48 cells, k = 2, motif = 63.
- Full ik1 code: `ik12f16016e5dd60785570b64c1438c213b1467d0f9a085727fe78391484ad586e2`
- Palette class 29, light ground.
- Reproduce the colour seal:

```
cd python && python3 -m inkan_standard.verify seal --data 'Inkan' --render seal.png --scale 4 --no-tag
```

| File | Presentation |
|---|---|
| `inkan-light-colour-v3.png` | Colour seal, Seal v3 (the seal, identical to the command's output) |
| `inkan-light-grey-v1.png` | `grey/v1`, white ground (draft) |
| `inkan-light-mono-v1.png` | `mono/v1`, white ground, black marks (draft) |

## Seal 2: BSV, dark ground

- Input data, verbatim: `BSV`, encoded as text (NFC, UTF-8).
- Kind: the default empty kind, as on the front page. It resolves to 48 cells, k = 2, motif = 63.
- Full ik1 code: `ik1338e1374d010cc788890f95fc8802f2352b43510a33981f9938c2f8d126cf7f6`
- Palette class 4, dark ground.
- Reproduce the colour seal:

```
cd python && python3 -m inkan_standard.verify seal --data 'BSV' --render seal.png --scale 4 --no-tag
```

| File | Presentation |
|---|---|
| `bsv-dark-colour-v3.png` | Colour seal, Seal v3 (the seal, identical to the command's output) |
| `bsv-dark-grey-v1.png` | `grey/v1`, black ground, levels inverted (draft) |
| `bsv-dark-mono-v1.png` | `mono/v1`, black ground, white marks (draft) |

## Seal 3: a payment address, light ground

- Input data, verbatim: `1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2`, encoded as text (NFC, UTF-8).
- Kind: `address`, which resolves to 72 cells, k = 1, motif = 51 (tier t1).
- Full ik1 code: `ik112cf1aaca7ef50793d990e94c9ae889af6f9e8fdfc28b2f9a72d4028bde05dcd`
- Palette class 3, light ground.
- Reproduce the colour seal:

```
cd python && python3 -m inkan_standard.verify seal --data '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2' --kind address --render seal.png --scale 4 --no-tag
```

| File | Presentation |
|---|---|
| `address-light-colour-v3.png` | Colour seal, Seal v3 (the seal, identical to the command's output) |
| `address-light-grey-v1.png` | `grey/v1`, white ground (draft) |
| `address-light-mono-v1.png` | `mono/v1`, white ground, black marks (draft) |

Without `--no-tag` the command embeds the code as an `iTXt` hint, which does not change a pixel. The grey and black-and-white images are each canvas pixel repeated as a 4 x 4 block, never resampled or dithered.
