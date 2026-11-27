import React, { useEffect, useMemo, useState } from 'react';
import { MapContainer, TileLayer, Marker, Popup, Polyline, useMap } from 'react-leaflet';
import L from 'leaflet';
import {
  MapPinOff,
  Maximize2,
  Minimize2,
  Navigation,
  Layers,
  AlertTriangle,
  ShieldAlert,
  Info,
  Server,
  Compass
} from 'lucide-react';

export interface GeoLocationItem {
  id?: string | number;
  ip: string;
  label: string;
  country?: string;
  region?: string;
  city?: string;
  asn?: string;
  isp?: string;
  hostingType?: string;
  status?: 'clean' | 'suspicious' | 'malicious' | 'unresolved' | string;
  coordinates?: [number, number] | null; // [lat, lng]
  confidence?: number;
  timestamp?: string;
  latency?: string;
  step?: string;
  isPrimary?: boolean;
  isPrivate?: boolean;
  note?: string;
  hop_number?: number;
  role_category?: 'origin_side' | 'intermediate_relay' | 'trusted_receiving' | 'private_internal' | 'unverified_forged' | 'reserved_doc' | 'unknown' | string;
  trust_classification?: string;
  protocol?: string;
  server_name?: string;
  hostname?: string;
  role_explanation?: string;
  raw_header?: string;
}

export interface LeafletMapProps {
  locations: GeoLocationItem[];
  primaryLocation?: GeoLocationItem;
  selectedId?: string | number;
  onSelectLocation?: (location: GeoLocationItem, index: number) => void;
  height?: string;
  className?: string;
  showRoutePolylines?: boolean;
  initialTileProvider?: 'osm' | 'dark';
  allowTileToggle?: boolean;
  onFallbackToSvg?: () => void;
  isLoading?: boolean;
  error?: string | null;
}

/**
 * Validates that latitude and longitude are valid numbers within geographic boundaries
 * and does not represent an uninitialized [0, 0] null island.
 */
export const isValidCoordinate = (coords?: [number, number] | null): coords is [number, number] => {
  if (!coords || !Array.isArray(coords) || coords.length < 2) return false;
  const [lat, lng] = coords;
  if (typeof lat !== 'number' || typeof lng !== 'number') return false;
  if (isNaN(lat) || isNaN(lng)) return false;
  // Guard against null island [0, 0] commonly used as uninitialized default
  if (lat === 0 && lng === 0) return false;
  // Valid Earth boundaries
  if (lat < -90 || lat > 90 || lng < -180 || lng > 180) return false;
  return true;
};

/**
 * Creates custom vector divIcon for Leaflet markers displaying sequential hop numbers
 * and distinct colors for sending-side, intermediate relays, and receiving infrastructure.
 */
const createMarkerIcon = (
  hopNumber?: number,
  roleCategory?: string,
  status: string = 'clean',
  isPrimary: boolean = false,
  isSelected: boolean = false
): L.DivIcon => {
  const isMalicious = status === 'malicious';
  const isSuspicious = status === 'suspicious';

  // Distinct Color Scheme based on RFC email hop role:
  // - First identifiable sending-side server: Amber / Orange #f59e0b
  // - Intermediate transit relay: Blue #2563eb
  // - Final receiving infrastructure: Emerald #10b981
  let color = '#2563eb';
  if (isMalicious) {
    color = '#ef4444';
  } else if (roleCategory === 'origin_side') {
    color = '#f59e0b';
  } else if (roleCategory === 'trusted_receiving') {
    color = '#10b981';
  } else if (isSuspicious) {
    color = '#f59e0b';
  } else if (isPrimary) {
    color = '#6366f1';
  }

  const size = isSelected ? 28 : 24;
  const anchor = Math.round(size / 2);
  const displayText = hopNumber !== undefined && hopNumber !== null ? `${hopNumber}` : (isPrimary ? 'P' : '•');

  const pulseRing = (isMalicious || isPrimary || isSelected || roleCategory === 'origin_side') ? `
    <span style="position: absolute; top: -5px; left: -5px; width: ${size + 10}px; height: ${size + 10}px; border-radius: 9999px; background-color: ${color}; opacity: 0.35; animation: ping 2s cubic-bezier(0, 0, 0.2, 1) infinite;"></span>
  ` : '';

  return L.divIcon({
    className: 'custom-tracex-pin',
    html: `
      <div style="position: relative; display: flex; align-items: center; justify-content: center; width: ${size}px; height: ${size}px;">
        ${pulseRing}
        <div style="
          width: ${size}px;
          height: ${size}px;
          border-radius: 9999px;
          background-color: ${color};
          border: ${isSelected ? '3px solid #ffffff' : '2px solid #ffffff'};
          box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.4), 0 2px 4px -2px rgba(0, 0, 0, 0.4);
          display: flex;
          align-items: center;
          justify-content: center;
          color: #ffffff;
          font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
          font-weight: 800;
          font-size: ${displayText.length > 1 ? '10px' : '11px'};
          transition: transform 0.2s;
        ">
          ${displayText}
        </div>
      </div>
    `,
    iconSize: [size, size],
    iconAnchor: [anchor, anchor],
    popupAnchor: [0, -anchor - 4]
  });
};

/**
 * Helper component inside MapContainer to control zoom, bounds, and flying to selected location.
 */
interface MapViewControllerProps {
  locations: GeoLocationItem[];
  selectedLocation?: GeoLocationItem;
  triggerFit: number;
}

const MapViewController: React.FC<MapViewControllerProps> = ({ locations, selectedLocation, triggerFit }) => {
  const map = useMap();

  // Fit bounds when locations change or when reset button is clicked
  useEffect(() => {
    const valid = locations.filter((l): l is GeoLocationItem & { coordinates: [number, number] } =>
      isValidCoordinate(l.coordinates)
    );
    if (valid.length === 0) return;

    if (valid.length === 1) {
      map.setView([valid[0].coordinates[0], valid[0].coordinates[1]], 6, { animate: true });
    } else {
      const bounds = L.latLngBounds(valid.map((l) => l.coordinates));
      map.fitBounds(bounds, { padding: [50, 50], maxZoom: 8 });
    }
  }, [locations, map, triggerFit]);

  // Smoothly fly to selected marker
  useEffect(() => {
    if (selectedLocation && isValidCoordinate(selectedLocation.coordinates)) {
      map.flyTo(
        [selectedLocation.coordinates[0], selectedLocation.coordinates[1]],
        Math.max(map.getZoom(), 6),
        { animate: true, duration: 0.8 }
      );
    }
  }, [selectedLocation, map]);

  return null;
};

export const LeafletMap: React.FC<LeafletMapProps> = ({
  locations,
  primaryLocation,
  selectedId,
  onSelectLocation,
  height = '420px',
  className = '',
  showRoutePolylines = true,
  initialTileProvider = 'osm',
  allowTileToggle = true,
  onFallbackToSvg,
  isLoading = false,
  error = null
}) => {
  const [activeTileProvider, setActiveTileProvider] = useState<'osm' | 'dark'>(initialTileProvider);
  const [isFullscreen, setIsFullscreen] = useState<boolean>(false);
  const [triggerFit, setTriggerFit] = useState<number>(0);

  // Filter for valid coordinates only and sort chronologically by hop_number
  const validLocations = useMemo(() => {
    return locations
      .filter((loc): loc is GeoLocationItem & { coordinates: [number, number] } =>
        isValidCoordinate(loc.coordinates)
      )
      .sort((a, b) => (a.hop_number ?? 0) - (b.hop_number ?? 0));
  }, [locations]);

  // Check if all locations are private / RFC-1918 networks
  const hasPrivateLocationsOnly = useMemo(() => {
    if (locations.length === 0) return false;
    return validLocations.length === 0 && locations.some((l) => l.isPrivate);
  }, [locations, validLocations]);

  // Current active location
  const activeLocation = useMemo(() => {
    if (selectedId !== undefined) {
      const match = locations.find((l) => l.id === selectedId || l.ip === selectedId);
      if (match) return match;
    }
    return validLocations[0] || primaryLocation || locations[0];
  }, [locations, validLocations, selectedId, primaryLocation]);

  // Path coordinates for transit polyline
  const routePolylineCoords = useMemo(() => {
    return validLocations.map((l) => l.coordinates);
  }, [validLocations]);

  // Polyline stroke color based on highest threat in chain
  const polylineColor = useMemo(() => {
    if (validLocations.some((l) => l.status === 'malicious')) return '#ef4444';
    if (validLocations.some((l) => l.status === 'suspicious')) return '#f59e0b';
    return '#3b82f6';
  }, [validLocations]);

  // Default initial center
  const defaultCenter = useMemo<[number, number]>(() => {
    if (validLocations.length > 0) {
      return validLocations[0].coordinates;
    }
    return [30.0, 10.0];
  }, [validLocations]);

  // 1. Loading State
  if (isLoading) {
    return (
      <div
        style={{ height }}
        className={`relative rounded-2xl border border-slate-200 bg-slate-900 p-6 text-white shadow-sm flex flex-col items-center justify-center space-y-3 ${className}`}
      >
        <div className="h-10 w-10 rounded-full border-3 border-blue-500 border-t-transparent animate-spin"></div>
        <p className="text-xs font-mono text-slate-300">Resolving IP Geolocation & Initializing OpenStreetMap...</p>
      </div>
    );
  }

  // 2. Error State
  if (error) {
    return (
      <div
        style={{ height }}
        className={`relative rounded-2xl border border-red-500/30 bg-slate-900 p-6 text-white shadow-sm flex flex-col justify-between overflow-hidden ${className}`}
      >
        <div className="flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-red-400" />
            <span className="text-xs font-mono font-bold tracking-wider uppercase text-red-300">
              Geolocation Service Failure
            </span>
          </div>
          <span className="text-[11px] font-mono text-red-400 bg-red-500/10 border border-red-500/20 px-2.5 py-0.5 rounded-full">
            Error
          </span>
        </div>

        <div className="my-auto py-4 max-w-md mx-auto text-center space-y-3">
          <div className="mx-auto w-12 h-12 rounded-2xl bg-red-500/10 border border-red-500/20 flex items-center justify-center text-red-400">
            <ShieldAlert className="w-6 h-6" />
          </div>
          <h3 className="text-sm font-bold text-white">Geolocation Query Failed</h3>
          <p className="text-xs text-red-300/90 leading-relaxed font-mono bg-red-950/40 p-3 rounded-xl border border-red-900/50">
            {error}
          </p>
          {onFallbackToSvg && (
            <button
              type="button"
              onClick={onFallbackToSvg}
              className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-xl bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold shadow-md transition-all cursor-pointer"
            >
              <span>Switch to Transit Topology View</span>
            </button>
          )}
        </div>

        <div className="text-[11px] text-slate-500 border-t border-slate-800 pt-3">
          <span>Backend service: /api/geolocation</span>
        </div>
      </div>
    );
  }

  // 3. Empty State: No Valid Geographic Coordinates
  if (validLocations.length === 0) {
    return (
      <div
        style={{ height }}
        className={`relative rounded-2xl border border-slate-200 bg-slate-900 p-6 text-white shadow-sm flex flex-col justify-between overflow-hidden ${className}`}
      >
        <div className="absolute inset-0 opacity-10 pointer-events-none bg-[radial-gradient(#3b82f6_1px,transparent_1px)] [background-size:16px_16px]"></div>

        <div className="relative z-10 flex items-center justify-between border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <MapPinOff className="w-4 h-4 text-slate-400" />
            <span className="text-xs font-mono font-bold tracking-wider uppercase text-slate-200">
              Email Origin & Geolocation
            </span>
          </div>
          <span className="text-[11px] font-mono text-amber-400 bg-amber-500/10 border border-amber-500/20 px-2 py-0.5 rounded-full">
            {hasPrivateLocationsOnly ? 'Private Network' : 'No Coordinates'}
          </span>
        </div>

        <div className="relative z-10 my-auto py-6 max-w-md mx-auto text-center space-y-3">
          <div className="mx-auto w-12 h-12 rounded-2xl bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-400">
            <Compass className="w-6 h-6" />
          </div>
          <h3 className="text-sm font-bold text-white">
            {hasPrivateLocationsOnly
              ? 'Private / Non-Routable IP Addresses Detected'
              : 'No Geographic Coordinates Available for Extracted IP(s)'}
          </h3>
          <p className="text-xs text-slate-400 leading-relaxed">
            {hasPrivateLocationsOnly
              ? 'The extracted relay IPs are private local network addresses (RFC-1918 / loopback / link-local) that do not route on the public internet. By design, private subnets do not have public geographical coordinates.'
              : 'The extracted email routing hops or sender IP do not contain verified public geolocation coordinates. TRACE-X never manufactures or displays fake sender locations.'}
          </p>

          <div className="rounded-xl bg-slate-800/60 p-3 border border-slate-700 text-left text-[11px] text-slate-300 space-y-1">
            <div className="flex items-center gap-1.5 font-semibold text-slate-200">
              <Info className="w-3.5 h-3.5 text-blue-400" />
              <span>Forensic Integrity Rule</span>
            </div>
            <p className="text-slate-400 text-[10px] leading-relaxed">
              OpenStreetMap displays empirical coordinates provided by the backend geolocation service.
              Non-routable IP addresses are properly identified as internal infrastructure rather than mapped to random locations.
            </p>
          </div>

          {onFallbackToSvg && (
            <div className="pt-2">
              <button
                type="button"
                onClick={onFallbackToSvg}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition-all cursor-pointer"
              >
                <Server className="w-3.5 h-3.5" />
                <span>View Network Node Topology</span>
              </button>
            </div>
          )}
        </div>

        <div className="relative z-10 text-[11px] text-slate-500 border-t border-slate-800 pt-3 flex items-center justify-between">
          <span>Extracted Hops: {locations.length} Node(s)</span>
          <span className="font-mono text-slate-400">
            {hasPrivateLocationsOnly ? 'Type: RFC-1918 / Loopback' : 'Resolution: Unmapped'}
          </span>
        </div>
      </div>
    );
  }

  // 4. Interactive Leaflet + OpenStreetMap Map
  return (
    <div
      className={`relative rounded-2xl border border-slate-200 bg-slate-900 shadow-sm overflow-hidden text-white flex flex-col ${
        isFullscreen ? 'fixed inset-4 z-50 h-[calc(100vh-2rem)]' : ''
      } ${className}`}
      style={{ height: isFullscreen ? 'calc(100vh - 2rem)' : height }}
    >
      {/* Top Map Control Bar with Sequential Route Legend */}
      <div className="relative z-10 flex flex-wrap items-center justify-between px-4 py-2.5 bg-slate-900/90 backdrop-blur-md border-b border-slate-800 gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <span className="flex h-2.5 w-2.5 rounded-full bg-emerald-500 animate-ping"></span>
          <span className="text-xs font-mono font-bold tracking-wider uppercase text-slate-200">
            Email Server Hop Route (Leaflet + OpenStreetMap)
          </span>
          <span className="text-[11px] font-mono text-slate-400 bg-slate-800 border border-slate-700 px-2 py-0.5 rounded-md">
            {validLocations.length} Geolocated Hop{validLocations.length > 1 ? 's' : ''}
          </span>

          {/* Role Legend Pills */}
          <div className="hidden md:flex items-center gap-1.5 text-[10px] font-mono pl-2 border-l border-slate-800">
            <span className="inline-flex items-center gap-1 text-amber-400 bg-amber-500/10 px-1.5 py-0.5 rounded border border-amber-500/30">
              <span className="w-1.5 h-1.5 rounded-full bg-amber-400"></span> Sending Server
            </span>
            <span className="inline-flex items-center gap-1 text-blue-400 bg-blue-500/10 px-1.5 py-0.5 rounded border border-blue-500/30">
              <span className="w-1.5 h-1.5 rounded-full bg-blue-400"></span> Intermediate Relay
            </span>
            <span className="inline-flex items-center gap-1 text-emerald-400 bg-emerald-500/10 px-1.5 py-0.5 rounded border border-emerald-500/30">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-400"></span> Receiving MX
            </span>
          </div>
        </div>

        {/* Action Controls: Tile Switcher, Reset Zoom, Fullscreen */}
        <div className="flex items-center gap-1.5">
          {allowTileToggle && (
            <div className="flex items-center bg-slate-800/80 border border-slate-700 rounded-lg p-0.5 text-[10px] font-mono">
              <button
                type="button"
                onClick={() => setActiveTileProvider('osm')}
                className={`px-2 py-1 rounded transition-all cursor-pointer ${
                  activeTileProvider === 'osm' ? 'bg-blue-600 text-white font-bold' : 'text-slate-400 hover:text-white'
                }`}
                title="OpenStreetMap Standard Tiles"
              >
                OSM Standard
              </button>
              <button
                type="button"
                onClick={() => setActiveTileProvider('dark')}
                className={`px-2 py-1 rounded transition-all cursor-pointer ${
                  activeTileProvider === 'dark' ? 'bg-blue-600 text-white font-bold' : 'text-slate-400 hover:text-white'
                }`}
                title="CartoDB Dark Matter (Dark SOC Theme)"
              >
                SOC Dark
              </button>
            </div>
          )}

          <button
            type="button"
            onClick={() => setTriggerFit((prev) => prev + 1)}
            title="Reset Zoom & Fit All Locations"
            className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition-all cursor-pointer text-xs"
          >
            <Navigation className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={() => setIsFullscreen((prev) => !prev)}
            title={isFullscreen ? 'Exit Fullscreen' : 'Fullscreen Map'}
            className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700 transition-all cursor-pointer text-xs"
          >
            {isFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {/* Map Canvas Mount Node */}
      <div className="relative flex-1 w-full h-full">
        <MapContainer
          center={defaultCenter}
          zoom={validLocations.length > 1 ? 3 : 6}
          scrollWheelZoom={true}
          style={{ width: '100%', height: '100%', backgroundColor: '#0f172a' }}
        >
          {/* Tile Layer: OpenStreetMap Standard or CartoDB Dark Matter */}
          {activeTileProvider === 'osm' ? (
            <TileLayer
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors'
              url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
              maxZoom={19}
            />
          ) : (
            <TileLayer
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener noreferrer">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions" target="_blank" rel="noopener noreferrer">CARTO</a>'
              url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
              subdomains="abcd"
              maxZoom={20}
            />
          )}

          {/* Controller for Fit Bounds and Dynamic Location Selection */}
          <MapViewController
            locations={validLocations}
            selectedLocation={activeLocation}
            triggerFit={triggerFit}
          />

          {/* Polyline Route between Hops */}
          {showRoutePolylines && routePolylineCoords.length > 1 && (
            <Polyline
              positions={routePolylineCoords}
              pathOptions={{
                color: polylineColor,
                weight: 3,
                opacity: 0.85,
                dashArray: '6, 6'
              }}
            />
          )}

          {/* Location Markers with Custom Sequential Threat & Role Aware DivIcons */}
          {validLocations.map((loc, idx) => {
            const isSelected = activeLocation?.ip === loc.ip || activeLocation?.id === loc.id;
            const hopNum = loc.hop_number ?? (idx + 1);
            const icon = createMarkerIcon(hopNum, loc.role_category, loc.status, loc.isPrimary || idx === 0, isSelected);

            const isMalicious = loc.status === 'malicious';
            const isSuspicious = loc.status === 'suspicious';
            const badgeBg = isMalicious ? '#fee2e2' : isSuspicious ? '#fef3c7' : '#dbeafe';
            const badgeText = isMalicious ? '#b91c1c' : isSuspicious ? '#b45309' : '#1d4ed8';
            const badgeBorder = isMalicious ? '#fca5a5' : isSuspicious ? '#fcd34d' : '#93c5fd';

            const roleBadgeBg = loc.role_category === 'origin_side' ? '#fef3c7' : loc.role_category === 'trusted_receiving' ? '#d1fae5' : '#dbeafe';
            const roleBadgeText = loc.role_category === 'origin_side' ? '#92400e' : loc.role_category === 'trusted_receiving' ? '#065f46' : '#1e40af';
            const roleBadgeBorder = loc.role_category === 'origin_side' ? '#fcd34d' : loc.role_category === 'trusted_receiving' ? '#6ee7b7' : '#93c5fd';

            return (
              <Marker
                key={loc.id ?? `${loc.ip}-${idx}`}
                position={loc.coordinates}
                icon={icon}
                eventHandlers={{
                  click: () => {
                    if (onSelectLocation) {
                      onSelectLocation(loc, idx);
                    }
                  }
                }}
              >
                {/* Popup displaying complete sequential hop telemetry */}
                <Popup className="tracex-custom-popup">
                  <div style={{ minWidth: '240px', maxWidth: '300px', color: '#0f172a', padding: '4px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '6px', borderBottom: '1px solid #e2e8f0', paddingBottom: '4px' }}>
                      <span style={{ fontSize: '10px', fontWeight: 800, textTransform: 'uppercase', color: '#475569', display: 'flex', alignItems: 'center', gap: '4px' }}>
                        <span style={{ background: '#0f172a', color: '#ffffff', borderRadius: '9999px', width: '16px', height: '16px', display: 'inline-flex', alignItems: 'center', justifyContent: 'center', fontSize: '9px' }}>
                          {hopNum}
                        </span>
                        {loc.step || `Hop #${hopNum}`}
                      </span>
                      <span style={{ fontSize: '9px', fontWeight: 700, padding: '2px 6px', borderRadius: '9999px', textTransform: 'uppercase', background: badgeBg, color: badgeText, border: `1px solid ${badgeBorder}` }}>
                        {loc.status || 'Clean'}
                      </span>
                    </div>

                    <div style={{ fontSize: '13px', fontWeight: 800, color: '#0f172a', marginBottom: '2px' }}>
                      {loc.server_name || loc.label}
                    </div>
                    <div style={{ fontFamily: 'ui-monospace, monospace', fontSize: '12px', fontWeight: 700, color: '#2563eb', marginBottom: '6px' }}>
                      {loc.ip}
                    </div>

                    {/* Role Classification Tag */}
                    {loc.trust_classification && (
                      <div style={{ marginBottom: '6px' }}>
                        <span style={{ fontSize: '9px', fontWeight: 700, padding: '2px 6px', borderRadius: '4px', background: roleBadgeBg, color: roleBadgeText, border: `1px solid ${roleBadgeBorder}`, display: 'inline-block' }}>
                          {loc.trust_classification}
                        </span>
                      </div>
                    )}

                    <div style={{ fontSize: '11px', color: '#334155', lineHeight: '1.4' }}>
                      {loc.hostname && loc.hostname !== 'N/A' && (
                        <div style={{ marginBottom: '2px' }}>
                          <strong style={{ color: '#64748b' }}>Hostname:</strong> {loc.hostname}
                        </div>
                      )}
                      <div style={{ marginBottom: '2px' }}>
                        <strong style={{ color: '#64748b' }}>Location:</strong> {[loc.city, loc.region, loc.country].filter(Boolean).join(', ') || 'Unknown'}
                      </div>
                      {loc.isp && (
                        <div style={{ marginBottom: '2px' }}>
                          <strong style={{ color: '#64748b' }}>ISP / Org:</strong> {loc.isp}
                        </div>
                      )}
                      {loc.asn && (
                        <div style={{ marginBottom: '2px', fontFamily: 'monospace', fontSize: '10px' }}>
                          <strong style={{ color: '#64748b' }}>ASN:</strong> {loc.asn}
                        </div>
                      )}
                      {loc.protocol && (
                        <div style={{ marginBottom: '2px' }}>
                          <strong style={{ color: '#64748b' }}>Protocol:</strong> {loc.protocol}
                        </div>
                      )}
                      {loc.timestamp && (
                        <div style={{ marginBottom: '2px', fontSize: '10px', color: '#64748b' }}>
                          <strong>Time:</strong> {loc.timestamp}
                        </div>
                      )}
                      <div style={{ fontFamily: 'ui-monospace, monospace', fontSize: '10px', color: '#64748b', borderTop: '1px dashed #e2e8f0', paddingTop: '4px', marginTop: '6px' }}>
                        Coords: {loc.coordinates[0].toFixed(4)}° N, {loc.coordinates[1].toFixed(4)}° E
                      </div>
                      <div style={{ fontSize: '9px', fontStyle: 'italic', color: '#94a3b8', marginTop: '4px', borderTop: '1px solid #f1f5f9', paddingTop: '4px' }}>
                        Route line indicates chronological mail hop progression, not physical network cabling.
                      </div>
                    </div>
                  </div>
                </Popup>
              </Marker>
            );
          })}
        </MapContainer>
      </div>

      {/* Bottom Telemetry Bar */}
      <div className="relative z-10 flex flex-wrap items-center justify-between px-4 py-2 bg-slate-900/95 border-t border-slate-800 text-[11px] text-slate-400">
        <div className="flex items-center gap-3">
          <span>Click any marker to inspect node telemetry.</span>
          {activeLocation && (
            <span className="font-mono text-amber-400">
              Active: <strong>{activeLocation.label}</strong> ({activeLocation.ip})
            </span>
          )}
        </div>
        {activeLocation && isValidCoordinate(activeLocation.coordinates) && (
          <div className="font-mono text-slate-400">
            Lat: {activeLocation.coordinates[0].toFixed(4)}° • Lon: {activeLocation.coordinates[1].toFixed(4)}°
          </div>
        )}
      </div>
    </div>
  );
};
