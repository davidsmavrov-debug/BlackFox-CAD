# BlackFox Profile Builder v1.0.1


Free and open-source profile modeling for [IngeTrazo](https://ingetrazo.com/). Sweep sections along a path, assemble repeating components, organize native IGZ profile libraries, and take off quantities.

## GOST source notice

**GOST source and terms of use:** [MetalGuide](https://metalguide.ru/sortament) identifies its catalog as numerical tables derived from GOST standards. BlackFox used nominal dimensions and reference areas/masses to generate original CAD profiles; it did not copy the site's drawings, text, layout or software. No explicit redistribution licence for MetalGuide's compiled tables could be verified, and no such permission is claimed. BlackFox's GPL-3.0-only licence applies to its original code and contributions, not third-party rights. We will comply with valid rights-holder removal requests. [Detailed sources](Standardized%20SOURCES.md).

## Install

Tested with **IngeTrazo 0.6.6 on Windows**. When the extension is listed in IngeTrazo, use **Extensions → Manage extensions** and search for **Profile Builder**.

For manual installation, download the public Profile Builder ZIP from the release assets. In IngeTrazo, open **Extensions → Open extensions folder** and extract the ZIP there. Keep the **blackfox_profile_builder** folder intact so its **__init__.py** sits directly inside it. Restart IngeTrazo and choose **Extensions → Profile Builder**.

The package includes the Python source and section catalog. It runs with IngeTrazo's bundled dependencies and requires no separate installation or account.

## What it does

- **Build.** Sweep profiles along drawn or selected paths, stamp a section into the model, or revolve it around an axis. Adjust placement, width, height, rotation, offsets, and material.
- **Members.** Read and apply settings, replace paths, extend, shorten, split, or trim. Snap to member and assembly centerlines when drawing.
- **Assemblies.** Combine swept members and repeating IGZ components with configurable spacing, setbacks, and orientation. Save and reuse recipes.
- **Quantities.** Report length, surface area, volume, mass, and cost as applicable. Assign marks and export CSV or HTML.
- **Libraries.** Add a folder of native IGZ profiles to the catalog once. The folder name is the library name. Create profiles from a face, an edge chain, or dimensions.

The **Help** tab explains each workflow. **About** shows the version, credits, and license.


## Section catalog

The public release includes **10,531 documented profiles across 83 libraries**: 1,792 European steel sections, 8,739 additional documented international steel, aluminium and timber sections. Profiles are sorted by nominal or measured size, with numbered designations in natural order. Users can register their own native IGZ profile folders. The catalog displays the standard edition reported by the source. The EN 10365 entries use the 2017 designation in the dataset. Arc outlines are tessellated when modeled. [Steel Section Database and its data conventions](https://github.com/ulmewix/Steel_Section_Database/tree/524172a3fff6a2c4da03f56a577402aa3a88876a)

The extension reads local IGZ profile libraries. Assembly recipes reference their repeating component files. Keep those files with the recipe when sharing it. SketchUp assembly recipes and PLB libraries are outside the import workflow.

## License and credits

BlackFox Profile Builder is licensed under the **GNU General Public License version 3 only** (GPL-3.0-only). The full license is included in the package. The European section data is derived from Adam Koudelka's MIT-licensed Steel Section Database. Its copyright and license notice are included separately.

Created by **David Mavrov** with development assistance from ChatGPT (OpenAI). BlackFox Profile Builder is an independent community extension. [BlackFox-CAD](https://github.com/davidsmavrov-debug/BlackFox-CAD) · [Support David Mavrov on Ko-fi](https://ko-fi.com/davidmavrov)


## Documented international sections

Sources, dimensions, standard references and attribution: [Standardized sources](Standardized%20SOURCES.md) and [license notices](Standardized%20LICENSES.txt). All legacy libraries are excluded from the public edition; the private edition retains them. All 8,739 newly generated public sections passed native IngeTrazo and Rhino straight-solid geometry checks.


GOST expansion: 5,235 validated sections from 25 series. 123 matching GOST R 57837-2017 I/H sections replaced by identical dimensional designations in current GOST 35087-2024. The catalog retains exact published edition labels.


## Revolve in 1.0.1

Select an edge or pick two axis points. Set segments, signed sweep angle, and **Axis clearance (mm)**, measured radially from the nearest profile boundary to the axis. A positive clearance is suggested for hollow or rounded profiles close to the axis; choose any supported nonnegative distance. Zero keeps the previous axis placement when it produces a valid solid. If the mesh resolution cannot represent the requested clearance or angular step, increase the clearance or reduce segment count. The extension rejects collapsed or non-manifold solid revolutions instead of silently changing the dimension.
