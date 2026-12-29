# Artwork

`DiFiro.ico` comes unchanged from the DiFiro brand kit (HD edition, `Windows/DiFiro.ico`). Author: the DiFiro project. License: [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

Origin: the lynx mascot Fira was first drawn in PixelLab. The HD portrait is an AI-assisted redraw made with GPT Image from that drawing.

`DiFiro.manifest` is part of the program source.

`DiFiro-on-dark.svg` is the DiFiro project's logo from the second brand kit
(`DiFiro/Logo/DiFiro-on-dark.svg`), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
The embedded raster adds the dark background. Reproduce it with

```sh
rsvg-convert -w 846 -h 200 -b '#1d142a' assets/DiFiro-on-dark.svg | magick png:- -depth 8 bgra:assets/DiFiro.bgra
```

The light-background variant `DiFiro-on-light.svg` is from the same DiFiro brand kit, by the DiFiro project, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The README screenshots show a synthetic Windows lab session from the development cycle leading to lab.375.
