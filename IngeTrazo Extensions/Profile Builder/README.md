# BlackFox Profile Builder v1.0.0

![BlackFox Profile Builder](BlackFox%20Profile%20Builder%20-%20GitHub%20logo.png)

Free and open-source profile modeling for [IngeTrazo](https://ingetrazo.com/). Sweep sections along a path, assemble repeating components, organize native IGZ profile libraries, and take off quantities.

## Install

Tested with **IngeTrazo 0.6.6 on Windows**. When the extension is listed in IngeTrazo, use **Extensions → Manage extensions** and search for **Profile Builder**.

For manual installation, download [BlackFox_Profile_Builder_1.0.0.zip](BlackFox_Profile_Builder_1.0.0.zip?raw=1). The [SHA-256 checksum](BlackFox_Profile_Builder_1.0.0.zip.sha256) is available beside it. In IngeTrazo, open **Extensions → Open extensions folder** and extract the ZIP there. Keep the **blackfox_profile_builder** folder intact so its **__init__.py** sits directly inside it. Restart IngeTrazo and choose **Extensions → Profile Builder**.

The package includes the Python source and section catalog. It runs with IngeTrazo's bundled dependencies and requires no separate installation or account.

## What it does

- **Build.** Sweep profiles along drawn or selected paths, stamp a section into the model, or revolve it around an axis. Adjust placement, width, height, rotation, offsets, and material.
- **Members.** Read and apply settings, replace paths, extend, shorten, split, or trim. Snap to member and assembly centerlines when drawing.
- **Assemblies.** Combine swept members and repeating IGZ components with configurable spacing, setbacks, and orientation. Save and reuse recipes.
- **Quantities.** Report length, surface area, volume, mass, and cost as applicable. Assign marks and export CSV or HTML.
- **Libraries.** Add a folder of native IGZ profiles to the catalog once. The folder name is the library name. Create profiles from a face, an edge chain, or dimensions.

The **Help** tab explains each workflow. **About** shows the version, credits, and license.

![BlackFox Profile Builder catalog preview](blackfox_profile_builder.webp)

## Section catalog

The community package includes **1,792 European sections** across 16 families, including IPE, HE, channels, angles, and hollow sections. The catalog displays the standard edition reported by the source. The EN 10365 entries use the 2017 designation in the dataset. Arc outlines are tessellated when modeled. [Steel Section Database and its data conventions](https://github.com/ulmewix/Steel_Section_Database/tree/524172a3fff6a2c4da03f56a577402aa3a88876a)

The extension reads local IGZ profile libraries. Assembly recipes reference their repeating component files. Keep those files with the recipe when sharing it. SketchUp assembly recipes and PLB libraries are outside the import workflow.

## License and credits

BlackFox Profile Builder is licensed under the **GNU General Public License version 3 only** (GPL-3.0-only). The full license is included in the package. The European section data is derived from Adam Koudelka's MIT-licensed Steel Section Database. Its copyright and license notice are included separately.

Created by **David Mavrov** with development assistance from ChatGPT (OpenAI). BlackFox Profile Builder is an independent community extension. [BlackFox-CAD](https://github.com/davidsmavrov-debug/BlackFox-CAD) · [Support David Mavrov on Ko-fi](https://ko-fi.com/davidmavrov)
