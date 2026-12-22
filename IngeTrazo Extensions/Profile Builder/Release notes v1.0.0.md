![BlackFox Profile Builder](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/download/profile-builder-v1.0.0/blackfox_profile_builder_logo.png)

Free and open-source IngeTrazo extension for sweeping profiles along paths, building reusable assemblies, and reporting quantities.

## Install

Download [BlackFox_Profile_Builder_1.0.0.zip](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/download/profile-builder-v1.0.0/BlackFox_Profile_Builder_1.0.0.zip). Download the [SHA-256 checksum](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/download/profile-builder-v1.0.0/BlackFox_Profile_Builder_1.0.0.zip.sha256) to verify it. Extract the **blackfox_profile_builder** folder into IngeTrazo's **Extensions → Open extensions folder**, then restart IngeTrazo. Choose **Extensions → Profile Builder**.

## What’s new in v1.0.0

This is the first BlackFox Profile Builder release. Choose a section and draw or select its path. BlackFox sweeps the section into a native IngeTrazo group that retains the route and profile settings. You can apply a new section, change the route, extend or split the member, or trim it to a face or cutter. The same workspace provides stamping and revolve tools.

An assembly combines swept rails and repeating native IGZ components. Configure spacing, setbacks, and orientation, then save the recipe for another model. The Quantities tab reports dimensions, surface area, volume, mass, and cost as applicable, with CSV and HTML export.

## Profiles and libraries

The public release includes **12,393 profiles across 114 libraries**: 1,792 European steel sections, 8,739 additional documented international steel, aluminium and timber sections, and remaining regional steel stock. Profiles are sorted by nominal or measured size, with numbered designations in natural order. Users can register their own native IGZ profile folders. Use **Libraries** to add your own local folders of native IGZ sections or create a profile from geometry or dimensions. The **Help** tab explains each workflow. The [full guide](https://github.com/davidsmavrov-debug/BlackFox-CAD/tree/main/IngeTrazo%20Extensions/Profile%20Builder) includes a first-beam walkthrough, a railing example, and troubleshooting.

## Credits and licenses

- Project creator: David Mavrov
- Development assistance: ChatGPT (OpenAI)
- [Steel Section Database](https://github.com/ulmewix/Steel_Section_Database): Adam Koudelka, MIT
- BlackFox Profile Builder: GPL-3.0-only

## Verification status

Tested on Windows with IngeTrazo 0.6.6. The release checks covered both built-in profile catalogs, straight and multi-span builds, native save and reopen, path editing, custom libraries, assemblies, and report exports. In live comparisons with SketchUp Profile Builder 2, the straight tube and two-leg elbow matched the displayed length, surface area, and volume.

## Support

[Support David Mavrov on Ko-fi](https://ko-fi.com/davidmavrov)


## Documented international sections

Sources, dimensions, standard references and attribution: [Standardized sources](blackfox_profile_builder/Standardized%20SOURCES.md) and [license notices](blackfox_profile_builder/Standardized%20LICENSES.txt). 1,432 older matching entries were replaced; unmatched legacy entries retained. All 8,739 newly generated public sections passed native IngeTrazo and Rhino straight-solid geometry checks.


GOST expansion: 5,235 validated sections from 25 series. 123 matching GOST R 57837-2017 I/H sections replaced by identical dimensional designations in current GOST 35087-2024. The catalog retains exact published edition labels.
