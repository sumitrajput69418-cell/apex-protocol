import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatNumber(val: number, decimals: number = 2): string {
  if (isNaN(val) || val === undefined || val === null) return '0.00';
  return val.toFixed(decimals);
}

export function formatInteger(val: number): string {
  if (isNaN(val) || val === undefined || val === null) return '0';
  return Math.round(val).toLocaleString();
}
