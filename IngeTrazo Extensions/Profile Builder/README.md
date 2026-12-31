# BlackFox Profile Builder v1.0.2

**Tutorial maintenance update v1.0.2:** [Download the updated extension](BlackFox_Profile_Builder_1.0.2.zip) with the new narrated tutorial link. Functionality is unchanged. Install this version instead of the previous standalone copy/package; previous tagged releases remain available.


![BlackFox Profile Builder](BlackFox%20Profile%20Builder%20-%20GitHub%20logo.png)

BlackFox Profile Builder is a free, open-source extension for [IngeTrazo](https://ingetrazo.com/) for modeling beams, columns, rails, trim, frames, and other objects that follow a path. You pick a cross-section and a route. The extension sweeps the section along the route, joins the spans at bends, and creates a native group that keeps the section and path settings for later editing.

It also builds assemblies, such as a railing made from swept rails and repeating posts, and produces quantity and cost reports from the model.

## GOST source notice

**GOST source and terms of use:** [MetalGuide](https://metalguide.ru/sortament) identifies its catalog as numerical tables derived from GOST standards. BlackFox used nominal dimensions and reference areas/masses to generate original CAD profiles; it did not copy the site's drawings, text, layout or software. No explicit redistribution licence for MetalGuide's compiled tables could be verified, and no such permission is claimed. BlackFox's GPL-3.0-only licence applies to its original code and contributions, not third-party rights. We will comply with valid rights-holder removal requests. [Detailed sources](blackfox_profile_builder/Standardized%20SOURCES.md).

## Install

Tested with **IngeTrazo 0.6.6 on Windows**. When the catalog entry is available, search for **Profile Builder** under **Extensions → Manage extensions**.

For manual installation, download [BlackFox_Profile_Builder_1.0.1.zip](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/download/profile-builder-v1.0.1/BlackFox_Profile_Builder_1.0.1.zip) and its [SHA-256 checksum](https://github.com/davidsmavrov-debug/BlackFox-CAD/releases/download/profile-builder-v1.0.1/BlackFox_Profile_Builder_1.0.1.zip.sha256). In IngeTrazo, choose **Extensions → Open extensions folder** and extract the ZIP there. Keep the **blackfox_profile_builder** folder intact so **__init__.py** sits directly inside it. Restart IngeTrazo and open **Extensions → Profile Builder**.

The extension uses IngeTrazo's bundled dependencies and works with local files. The **Help** tab provides instructions in the workspace. **About** shows the version, credits, and license.

## Profiles, paths, and members

| Term | What it means in the model |
| --- | --- |
| **Profile** | The cross-section, such as an I-beam, a hollow tube, or a molding outline. It can be a face with holes or an open edge chain. |
| **Path** | The sequence of points the section follows. Draw it in the viewport or use existing connected edges. |
| **Member** | The native group produced by sweeping a profile along the path. BlackFox stores the path and settings so you can rebuild the member later. |
| **Assembly** | A reusable combination of swept rails and repeating native IGZ components that follows one route. |

A closed section produces a capped member along an open path. An open section sweeps a sheet, which can have surface area but no solid volume. With a closed route, the last span joins the first.

### Build your first beam

1. Open **Extensions → Profile Builder**. Choose **Europe · IPE**, then select **IPE 200**. The preview shows the outline, dimensions, and reference origin.
2. On **Build**, set **Straight length** to **3,000 mm** and click **Build straight**. IngeTrazo creates a three-metre member from the model origin along positive X.
3. Draw two connected edges at a right angle. Select both and click **Build on selection**. The same section follows the two spans and meets at a miter.
4. Select the new member and click **Members → Read selected member**. Change its rotation or placement point on **Build**, then use **Members → Apply Build settings** to regenerate it.

## Build and place geometry

**Draw path** uses IngeTrazo's viewport snaps. Click points in order and press **Enter** or double-click to finish. Snap to the first point to close the route. Use **Backspace** to remove the last point and **Esc** to cancel. Hold **Ctrl** near an existing BlackFox centerline to infer from it. **Home** cycles the placement point and **End** adds 45° of rotation. The Measurements box accepts a segment length in document units or an XYZ displacement.

**Build on selection** uses one continuous edge chain or loop. Select the route before pressing the button. In **Members**, **Expand path selection** follows connected loose edges until it reaches a junction. Finish editing any open group before inserting a member.

**Placement point** determines what part of the section sits on the path. The source origin is the default. Choose a bounding-box corner or midpoint to align an edge of the section. X/Y offsets act in the cross-section plane. Set width and height directly or use the scale controls. Leave **Link X and Y** on to preserve the proportions. Rotation, mirroring, tag, and material are also available.

**Stamp at origin** or **Place stamp in model** inserts a flat cross-section. **Revolve around edge** uses a selected model edge, and **Pick revolve axis** defines an axis from two viewport points. Choose the segment count and sweep angle. The bottom-left corner of the section bounds supplies the revolve reference.

## Edit members

Use **Read selected member** to recover a member's settings. **Apply catalog profile** swaps the cross-section while reusing the member's route. To change the route itself, select the member and the replacement edge chain, then click **Replace path from edges**.

- **Extend / shorten** uses a positive or negative distance at the chosen start or end.
- **Split member** divides a member at a distance measured from the beginning of its path.
- **Trim to selected face** uses a selected face plane to cut the chosen end. Select the face and the member together.
- **Trim with selected solid** uses one separate cutter group. The cutter remains in the model. The cut geometry can be measured. Use Undo to return to the editable member before the solid cut.
- **Thicken selected face** creates a member normal to a planar face.
- **Select matching members** selects members by section, tag, or mark.

Model edits use IngeTrazo's undo history.

## Build a railing assembly

1. In **Assemblies**, name the recipe and add two swept rails. Use their elevation settings to position the top and bottom rails.
2. Add a repeating post from a native IGZ file or capture a selected group from the model.
3. Choose spacing and start/end/junction placement. For posts no more than one metre apart, set **Spacing** to **1,000 mm** and enable **Even spacing within maximum**. Choose whether to keep posts upright, mirror them, or change their orientation at bends.
4. Draw a route or select an existing one and build the assembly. Select the result and use **Read selected assembly** to recover its parts. Edit the recipe and click **Update selected assembly** to rebuild it. You can also replace, extend, shorten, or split the route.
5. Use **Save recipe** to reuse the arrangement. Rail outlines are stored in the recipe. Repeating parts reference their IGZ files, so keep those files with the recipe when sharing or moving it.

## Create a local profile library

Open **Libraries** and create a folder or add an existing one. The folder appears under its own name in the catalog. Only folders you register are included. Add any subfolders individually.

A reusable **.igz** profile contains one XY face with optional holes, or one open XY edge chain. Use **Save selected geometry** to create a profile from a planar face or chain. **Create from dimensions** can generate a rectangular, circular, or hollow section. You can copy a built-in profile to your folder and edit its IGZ in IngeTrazo.

If you add or edit files separately, click **Refresh**. **Remove from catalog** forgets the folder and leaves its files on disk. **Open profile file** lets you try a single IGZ without registering a library.

The public release includes **10,531 documented profiles across 83 libraries**: 1,792 European steel sections, 8,739 additional documented international steel, aluminium and timber sections. Profiles are sorted by nominal or measured size, with numbered designations in natural order. Users can register their own native IGZ profile folders. The catalog displays the source's standard edition. Its EN 10365 series use the 2017 designation. Arc outlines are tessellated when modeled. [Steel Section Database and its data conventions](https://github.com/ulmewix/Steel_Section_Database/tree/524172a3fff6a2c4da03f56a577402aa3a88876a)

## Measure and export

Use **Quantities → All members** for BlackFox members throughout the drawing. **Selected members** narrows the report to the selection. **Include selected groups** can also measure ordinary IngeTrazo groups.

The report includes marks, path length, section area, surface area, solid volume, mass, and cost as applicable. For example, assign a steel tag with a density of **7,850 kg/m³** to estimate mass from modeled volume, or use a unit cost per metre to estimate cost from path length. Tag and material rates can both contribute. A member can also carry a fixed cost override.

Use **Assign marks** for numbered labels and **Show missing cost** to find entries without enough pricing data. **Export CSV / HTML** exports the current report scope for use in a spreadsheet or browser.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The section list is empty | Clear the search, switch libraries, or check that the registered folder contains compatible IGZ profiles directly inside it. |
| The build stops at a bend | Use one unbranched path. Remove coincident points and 180° reversals. A wide section may need more room at an inside corner. |
| A trim fails | Check the selected end. A face plane must cross that terminal span. A solid cutter must be closed and overlap the member. |
| Repeating parts are missing | Check the component file paths, spacing, setbacks, and whether infill or placement at junctions is enabled. |
| Mass or cost is blank | Enter a valid rate for a quantity the object provides. An open profile has no solid volume. |

## Credits and licenses

- Project creator: David Mavrov
- Development assistance: ChatGPT (OpenAI)
- BlackFox Profile Builder: [GPL-3.0-only](LICENSE)
- European section data: [Steel Section Database](https://github.com/ulmewix/Steel_Section_Database), Adam Koudelka, [MIT notice](blackfox_profile_builder/Steel%20Section%20Database%20LICENSE.txt)

## Verification status

Tested on Windows with IngeTrazo 0.6.6. The release checks covered the built-in profile catalogs, straight and multi-span builds, profile folders, native save and reopen, assembly recipes, editing, and reports. The straight tube and two-leg elbow were also compared against measurements from SketchUp Profile Builder 2.

## Support

[Report an issue](https://github.com/davidsmavrov-debug/BlackFox-CAD/issues) · [Support David Mavrov on Ko-fi](https://ko-fi.com/davidmavrov)


## Documented international sections

Sources, dimensions, standard references and attribution: [Standardized sources](blackfox_profile_builder/Standardized%20SOURCES.md) and [license notices](blackfox_profile_builder/Standardized%20LICENSES.txt). All legacy libraries are excluded from the public edition; the private edition retains them. All 8,739 newly generated public sections passed native IngeTrazo and Rhino straight-solid geometry checks.


GOST expansion: 5,235 validated sections from 25 series. 123 matching GOST R 57837-2017 I/H sections replaced by identical dimensional designations in current GOST 35087-2024. The catalog retains exact published edition labels.


## Revolve improvements in v1.0.1

A new Axis clearance control (millimetres, nearest section boundary to axis) makes hollow and rounded sections practical to revolve around an edge or a picked axis. The suggested positive gap is editable; zero preserves valid previous placements. The sweep accepts either sign, and collapsed/non-manifold geometry produces an actionable warning rather than a silently modified dimension. Full revolutions retain the inward orientation of the hollow cavity.
